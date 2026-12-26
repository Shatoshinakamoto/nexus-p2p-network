// metrics_test.go: GET /metrics access control, content and format.
//
// Covers: disabled by default (404); only GATEWAY_METRICS_TOKEN is accepted (not API keys or
// the admin key) and wrong tokens count as auth failures; configuration refuses a short token
// or one reused from another secret; counters move with real traffic; no request data leaks
// into labels; the exposition format is well formed with cumulative histograms; streaming
// responses still flush through the status-recording writer.
package gateway

import (
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const metricsToken = "metrics-token-0123456789abcdef"

func metricValue(t *testing.T, text, series string) float64 {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, series+" ") {
			v, err := strconv.ParseFloat(strings.TrimPrefix(line, series+" "), 64)
			if err != nil {
				t.Fatalf("bad value in %q", line)
			}
			return v
		}
	}
	return -1
}

func TestMetricsDisabledByDefault(t *testing.T) {
	e := setup(t, nil)
	eq(t, e.call("GET", "/metrics", adminKey, nil).status, 404, "no token configured: endpoint does not exist")
}

func TestMetricsTokenConfig(t *testing.T) {
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken = adminKey, enroll
	c.MetricsToken = "short"
	if c.Validate() == nil {
		t.Fatal("short metrics token accepted")
	}
	c.MetricsToken = adminKey
	if c.Validate() == nil {
		t.Fatal("metrics token equal to the admin key accepted")
	}
	c.MetricsToken = enroll
	if c.Validate() == nil {
		t.Fatal("metrics token equal to the enrollment token accepted")
	}
	c.MetricsToken = metricsToken
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got, err := ConfigFromEnv(func(k string) string {
		return map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_METRICS_TOKEN": metricsToken}[k]
	})
	if err != nil || got.MetricsToken != metricsToken {
		t.Fatalf("GATEWAY_METRICS_TOKEN not read: %v", err)
	}
}

func TestMetricsAccessAndContent(t *testing.T) {
	e := setup(t, func(c *Config) { c.MetricsToken = metricsToken })
	e.addNode("n1", 24, nil)
	k := e.userKey(1000000)

	// Access control: no token, an API key and the admin key are all refused.
	eq(t, e.call("GET", "/metrics", "", nil).status, 401, "no token")
	eq(t, e.call("GET", "/metrics", k, nil).status, 401, "a user API key is not a metrics token")
	eq(t, e.call("GET", "/metrics", adminKey, nil).status, 401, "the admin key is not a metrics token")
	// ...and the metrics token grants nothing else.
	eq(t, e.call("GET", "/v1/admin/keys", metricsToken, nil).status, 401, "metrics token on an admin route")

	// Traffic: one good chat, one unauthenticated chat, one streamed chat.
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hello", nil)).status, 200, "chat")
	eq(t, e.call("POST", "/v1/chat/completions", "", chat("x", nil)).status, 401, "unauthenticated chat")
	body := chat("stream me", nil)
	body["stream"] = true
	sr := e.call("POST", "/v1/chat/completions", k, body)
	eq(t, sr.status, 200, "streamed chat")
	if !strings.Contains(sr.text, "data: [DONE]") {
		t.Fatal("streamed response did not complete through the status-recording writer")
	}

	r := e.call("GET", "/metrics", metricsToken, nil)
	eq(t, r.status, 200, "metrics with the token")
	if ct := r.h.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", ct)
	}
	if r.h.Get("Cache-Control") != "no-store" {
		t.Fatal("metrics must not be cached")
	}
	txt := r.text

	if v := metricValue(t, txt, `p2p_gateway_http_requests_total{route="inference",code="2xx"}`); v != 2 {
		t.Fatalf("inference 2xx = %v, want 2", v)
	}
	if v := metricValue(t, txt, `p2p_gateway_http_requests_total{route="inference",code="4xx"}`); v != 1 {
		t.Fatalf("inference 4xx = %v, want 1", v)
	}
	if v := metricValue(t, txt, `p2p_gateway_errors_total{code="unauthenticated"}`); v < 5 {
		t.Fatalf("unauthenticated errors = %v, want >= 5", v)
	}
	if v := metricValue(t, txt, "p2p_gateway_auth_failures_total"); v < 5 {
		t.Fatalf("auth failures = %v, want >= 5 (metrics token, API key and admin routes)", v)
	}
	if v := metricValue(t, txt, `p2p_gateway_nodes{state="online"}`); v != 1 {
		t.Fatalf("online nodes = %v, want 1", v)
	}
	if metricValue(t, txt, "p2p_gateway_inflight_requests") != 0 {
		t.Fatal("in-flight requests should be 0 when idle")
	}
	if metricValue(t, txt, `p2p_gateway_build_info{version="`+Version+`"}`) != 1 {
		t.Fatal("build info missing")
	}

	// SECURITY: no request data in the output (CWE-200, CWE-400): no key secrets or IDs, no
	// client IP, no prompt text, no node endpoint.
	keyID, _ := e.call("GET", "/v1/usage", k, nil).json["key_id"].(string)
	for _, leak := range []string{k, "hello", "stream me", "127.0.0.1", metricsToken, adminKey} {
		if strings.Contains(txt, leak) {
			t.Fatalf("metrics output contains request or secret data %q", leak)
		}
	}
	if keyID != "" && strings.Contains(txt, keyID) {
		t.Fatal("metrics output contains a key ID")
	}

	// Format: every sample line is "name{labels} value", and histograms are cumulative.
	sample := regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[a-z_]+="[^"]*"(,[a-z_]+="[^"]*")*\})? [0-9.+Inf]+$`)
	var last float64 = -1
	for _, line := range strings.Split(strings.TrimSpace(txt), "\n") {
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			continue
		}
		if !sample.MatchString(line) {
			t.Fatalf("malformed sample line %q", line)
		}
		if strings.HasPrefix(line, `p2p_gateway_http_request_duration_seconds_bucket{route="inference"`) {
			v, _ := strconv.ParseFloat(line[strings.LastIndex(line, " ")+1:], 64)
			if v < last {
				t.Fatalf("histogram buckets not cumulative at %q", line)
			}
			last = v
		}
	}
	if last != metricValue(t, txt, `p2p_gateway_http_request_duration_seconds_count{route="inference"}`) {
		t.Fatal("+Inf bucket must equal the count")
	}
}

func TestMetricsErrorCodeCap(t *testing.T) {
	m := newMetrics()
	for i := 0; i < maxErrorCodes+10; i++ {
		m.observeError("code_" + strconv.Itoa(i))
	}
	if len(m.errors) > maxErrorCodes+1 { // the cap plus the "other" bucket
		t.Fatalf("error code labels not bounded: %d", len(m.errors))
	}
	if m.errors["other"] != 10 {
		t.Fatalf("overflow codes not folded into other: %d", m.errors["other"])
	}
}

func TestRouteClassesAreFixed(t *testing.T) {
	for p, want := range map[string]string{
		"/v1/chat/completions": "inference", "/api/generate": "inference", "/api/tags": "models", "/v1/tiers": "models", "/v1/combos": "models",
		"/v1/admin/keys/k123": "admin", "/v1/nodes/heartbeat": "nodes", "/v1/jobs/j1": "jobs",
		"/health": "health", "/metrics": "metrics", "/admin/app.js": "ui",
		"/anything/" + strings.Repeat("x", 100): "other", "/v1/../../etc/passwd": "other",
		"/v1/uploads/0123456789abcdef0123456789abcdef/parts/3": "files", "/v1/files": "files",
	} {
		eq(t, classifyRoute(p), want, p)
	}
}

// TestStatusWriterForwardsFlush: streaming handlers find http.Flusher on the wrapped writer,
// and the first status code written is the one recorded.
func TestStatusWriterForwardsFlush(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &statusWriter{ResponseWriter: rec}
	var w http.ResponseWriter = sw
	fl, ok := w.(http.Flusher)
	if !ok {
		t.Fatal("statusWriter must implement http.Flusher for streaming responses")
	}
	sw.WriteHeader(201)
	sw.WriteHeader(500) // ignored for the metric, like net/http ignores a second WriteHeader
	_, _ = sw.Write([]byte("x"))
	fl.Flush()
	if !rec.Flushed {
		t.Fatal("Flush not forwarded")
	}
	eq(t, sw.status, 201, "first status recorded")
	eq(t, http.NewResponseController(w).Flush(), error(nil), "ResponseController reaches the underlying writer")
}

// Latency stage 0 (docs/latency-roadmap.md): dispatch wait for every inference request; time
// to first token and the node's first chunk for streams; model load, prompt evaluation and
// generation speed as the node reports them, by cluster. Values a node reports out of range
// are ignored (CWE-20), and no request data becomes a label (CWE-200, CWE-400).
func TestMetricsLatency(t *testing.T) {
	e := setup(t, func(c *Config) { c.MetricsToken = metricsToken })
	n := e.addNode("n1", 24, nil) // 24 GB: cluster "mid"
	n.mu.Lock()
	n.timings = Map{"load_duration": 2e8, "prompt_eval_duration": 1e8, "eval_duration": 5e8} // 5 tokens in 0.5 s
	n.mu.Unlock()
	k := e.userKey(-1)
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("one", nil)).status, 200, "chat")
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("two words", Map{"stream": true})).status, 200, "streamed chat")
	eq(t, e.call("POST", "/api/generate", k, Map{"model": "m", "prompt": "three", "stream": true}).status, 200, "streamed generate")

	txt := e.call("GET", "/metrics", metricsToken, nil).text
	want := map[string]float64{
		"p2p_gateway_inference_dispatch_seconds_count":                           3,
		`p2p_gateway_time_to_first_token_seconds_count{cluster="mid"}`:           2,
		`p2p_gateway_node_first_chunk_seconds_count{cluster="mid"}`:              2,
		`p2p_gateway_node_load_seconds_count{cluster="mid"}`:                     3,
		`p2p_gateway_node_load_seconds_sum{cluster="mid"}`:                       0.6,
		`p2p_gateway_node_prompt_eval_seconds_sum{cluster="mid"}`:                0.3,
		`p2p_gateway_generation_tokens_per_second_count{cluster="mid"}`:          3,
		`p2p_gateway_generation_tokens_per_second_sum{cluster="mid"}`:            30,
		`p2p_gateway_generation_tokens_per_second_bucket{cluster="mid",le="5"}`:  0,
		`p2p_gateway_generation_tokens_per_second_bucket{cluster="mid",le="10"}`: 3,
	}
	for series, v := range want {
		if got := metricValue(t, txt, series); math.Abs(got-v) > 1e-9 {
			t.Fatalf("%s = %v, want %v", series, got, v)
		}
	}
	for _, f := range latencyFamilies {
		if !strings.Contains(txt, "# TYPE "+f.name+" histogram\n") {
			t.Fatalf("family %s missing", f.name)
		}
	}

	// Node-reported numbers are untrusted: negative, non-numeric, beyond the node timeout or
	// an absurd speed are all ignored, and the request itself still succeeds.
	n.mu.Lock()
	n.timings = Map{"load_duration": -5.0, "prompt_eval_duration": "soon", "eval_duration": 1e30}
	n.mu.Unlock()
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("bad stats", nil)).status, 200, "chat with bad stats")
	n.mu.Lock()
	n.timings = Map{"eval_duration": 1.0} // 5 tokens in 1 ns: above maxTokenRate
	n.mu.Unlock()
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("too fast", nil)).status, 200, "chat with an absurd speed")
	txt = e.call("GET", "/metrics", metricsToken, nil).text
	eq(t, metricValue(t, txt, `p2p_gateway_node_load_seconds_count{cluster="mid"}`), 3.0, "negative load ignored")
	eq(t, metricValue(t, txt, `p2p_gateway_node_prompt_eval_seconds_count{cluster="mid"}`), 3.0, "non-numeric prompt eval ignored")
	eq(t, metricValue(t, txt, `p2p_gateway_generation_tokens_per_second_count{cluster="mid"}`), 3.0, "out-of-range speeds ignored")
	eq(t, metricValue(t, txt, "p2p_gateway_inference_dispatch_seconds_count"), 5.0, "dispatch counts every request")
	for _, leak := range []string{"one", "two words", "three", "bad stats", "n1"} {
		if strings.Contains(txt, `"`+leak+`"`) {
			t.Fatalf("request data %q became a label", leak)
		}
	}
}

func TestMetricsLatencyBounds(t *testing.T) {
	m := newMetrics()
	for _, v := range []float64{-1, math.NaN(), math.Inf(1)} {
		m.observeLatency(latDispatch, "", v)
	}
	if len(m.latency) != 0 {
		t.Fatal("invalid samples must not create series")
	}
	for i := 0; i < maxLatencySeries+10; i++ {
		m.observeLatency(latNodeLoad, "c"+strconv.Itoa(i), 1)
	}
	if len(m.latency) != maxLatencySeries {
		t.Fatalf("latency series = %d, want the cap %d (CWE-400)", len(m.latency), maxLatencySeries)
	}
	m.observeLatency(latTokenRate, "", 15) // a new series past the cap is dropped
	if _, ok := m.latency[[2]string{latTokenRate, ""}]; ok {
		t.Fatal("series past the cap must be dropped")
	}
	h := &histogram{bounds: tokenRateBuckets}
	h.observe(15)
	if h.buckets[4] != 1 || len(h.buckets) != len(tokenRateBuckets) {
		t.Fatalf("token-rate buckets: %v", h.buckets)
	}
}

// metrics.go: Prometheus-format operational metrics for the gateway (GET /metrics).
//
// Purpose: lets operators watch request rates, error codes, latency, load and node health
// with any Prometheus-compatible scraper, so problems (overload, auth attacks, a Redis outage,
// nodes dropping off) are visible without reading logs. Written with the standard library
// only, in the Prometheus text exposition format 0.0.4, so no new dependency is needed.
//
// Inputs and trust boundaries:
//   - The scraper is untrusted until it presents GATEWAY_METRICS_TOKEN as a bearer token.
//     Without that setting the endpoint does not exist (404): deny by default.
//   - Request data never becomes a label. Labels come from fixed sets (route classes, status
//     classes) or from the gateway's own error codes, so a client cannot create new time
//     series (unbounded memory, CWE-400) or read other tenants' data from label values.
//
// Security controls:
//   - CWE-306 / NIST AC-3: a dedicated scrape token, compared in constant time (CWE-208).
//     Wrong tokens count as authentication failures and trigger the per-IP lockout (CWE-307).
//   - Least privilege (NIST AC-6): the metrics token cannot call any other endpoint, and the
//     configuration refuses a metrics token equal to the admin key or the enrollment token.
//   - CWE-200 / CWE-359: no key IDs, client IPs, model names, prompts or node endpoints in the
//     output; only counts, durations and gauges.
//   - CWE-400: fixed label sets, plus a cap on distinct error codes and latency series.
//   - CWE-20: latency numbers a node reports (load, prompt evaluation, tokens/s) are untrusted;
//     out-of-range values are dropped (server.go nodeSeconds, observeLatency below).
//
// Latency metrics (docs/latency-roadmap.md stage 0): dispatch wait, time to first token, the
// node's first chunk, and node-reported load, prompt evaluation and generation speed, labelled
// only by the gateway's own cluster names (docs/features/gateway-metrics.md).
//
// Dependencies: Go standard library only.
package gateway

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// durationBuckets are the upper bounds (seconds) of the request duration histogram. Chat
// requests can take minutes on CPU nodes, hence the long tail.
var durationBuckets = []float64{0.005, 0.025, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300}

// maxErrorCodes caps distinct error-code label values. Codes are compile-time constants today;
// the cap keeps a future dynamic code from growing the series set without bound (CWE-400).
const maxErrorCodes = 64

// classifyRoute maps a request path to a fixed route class used as a label value.
func classifyRoute(p string) string {
	switch {
	case p == "/v1/chat/completions" || p == "/api/chat" || p == "/api/generate" || p == "/v1/completions" ||
		p == "/v1/embeddings" || p == "/api/embed" || p == "/api/embeddings" ||
		p == "/v1/messages" || p == "/v1/messages/count_tokens" || p == "/v1/responses":
		return "inference"
	case p == "/v1/models" || strings.HasPrefix(p, "/v1/models/") || p == "/api/tags" || p == "/api/version" ||
		p == "/api/ps" || p == "/api/show" || p == "/v1/tiers" || p == "/v1/combos":
		return "models"
	case p == "/api/pull":
		return "admin"
	case strings.HasPrefix(p, "/v1/admin/"):
		return "admin"
	case strings.HasPrefix(p, "/v1/nodes/"):
		return "nodes"
	case strings.HasPrefix(p, "/v1/reach/"):
		return "reach" // ADR-026 rendezvous (reach_rendezvous.go); tokens and ids stay out of labels
	case strings.HasPrefix(p, "/v1/jobs/"):
		return "jobs"
	case p == "/v1/runs":
		return "runs" // sandbox runs (runs.go); Go gateway only
	case p == "/v1/files" || strings.HasPrefix(p, "/v1/files/") || p == "/v1/uploads" || strings.HasPrefix(p, "/v1/uploads/") ||
		p == "/v1/artifacts" || strings.HasPrefix(p, "/v1/artifacts/") || p == "/v1/exports" ||
		p == "/v1/buckets" || strings.HasPrefix(p, "/v1/buckets/") || p == "/v1/bucket-uploads" ||
		p == "/v1/bucket-links" || strings.HasPrefix(p, "/v1/bucket-public/"):
		// One class for file routes; ids stay out of labels (bounded cardinality, CWE-400).
		return "files"
	case p == "/v1/web/read" || p == "/v1/web/extract" || p == "/v1/web/jobs" || strings.HasPrefix(p, "/v1/web/jobs/"):
		return "web" // web research (web_jobs.go); job ids stay out of labels (CWE-400)
	case strings.HasPrefix(p, "/v1/p2p/pay/"):
		return "pay" // quotes, sessions and receipts; ids stay out of labels
	case p == "/v1/projects" || strings.HasPrefix(p, "/v1/projects/") || strings.HasPrefix(p, "/v1/sessions/"):
		// One class for project routes; ids and paths stay out of labels (CWE-400).
		return "projects"
	case p == "/v1/agents/runs" || strings.HasPrefix(p, "/v1/agents/runs/") || p == "/v1/agents/bundles":
		// One class for agent run routes; run ids stay out of labels (CWE-400).
		return "agents"
	case p == "/v1/missions" || strings.HasPrefix(p, "/v1/missions/") || p == "/v1/experimental":
		return "missions" // experimental missions (missions.go); ids stay out of labels (CWE-400)
	case p == "/v1/usage" || p == "/v1/status":
		return "account"
	case p == "/health":
		return "health"
	case p == "/metrics":
		return "metrics"
	case p == "/admin" || strings.HasPrefix(p, "/admin/"):
		return "ui"
	}
	return "other"
}

// statusClass turns an HTTP status into "2xx".."5xx" (0, meaning nothing was written, counts as 2xx:
// net/http sends 200 in that case).
func statusClass(code int) string {
	if code < 200 || code > 599 {
		return "2xx"
	}
	return fmt.Sprintf("%dxx", code/100)
}

// tokenRateBuckets are the upper bounds (tokens per second) of the generation-speed
// histogram: from slow CPU nodes (a few tokens/s) to fast GPUs.
var tokenRateBuckets = []float64{1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000}

type histogram struct {
	bounds  []float64 // upper bounds; nil means durationBuckets
	buckets []uint64  // per bucket, not cumulative; cumulated when rendered
	sum     float64
	count   uint64
}

func (h *histogram) bucketBounds() []float64 {
	if h.bounds == nil {
		return durationBuckets
	}
	return h.bounds
}

func (h *histogram) observe(v float64) {
	ub := h.bucketBounds()
	if h.buckets == nil {
		h.buckets = make([]uint64, len(ub))
	}
	for i, b := range ub {
		if v <= b {
			h.buckets[i]++
			break
		}
	}
	h.sum += v
	h.count++
}

// writeHistogram renders one histogram series. labels is "" or a rendered label list such
// as `cluster="edge"` (label values come only from fixed or operator-configured sets).
func writeHistogram(b *strings.Builder, name, labels string, h *histogram) {
	sep := ""
	if labels != "" {
		sep = ","
	}
	var cum uint64
	for i, ub := range h.bucketBounds() {
		cum += h.buckets[i]
		fmt.Fprintf(b, "%s_bucket{%s%sle=%q} %d\n", name, labels, sep, formatFloat(ub), cum)
	}
	fmt.Fprintf(b, "%s_bucket{%s%sle=\"+Inf\"} %d\n", name, labels, sep, h.count)
	if labels == "" {
		fmt.Fprintf(b, "%s_sum %s\n%s_count %d\n", name, formatFloat(h.sum), name, h.count)
		return
	}
	fmt.Fprintf(b, "%s_sum{%s} %s\n%s_count{%s} %d\n", name, labels, formatFloat(h.sum), name, labels, h.count)
}

// Latency metrics (docs/latency-roadmap.md stage 0: measure before tuning). Each is a
// histogram; the node ones are labelled by the cluster of the node that answered.
const (
	// From accepting an inference request to handing its final stage to the node-calling
	// loop: slot reservation, planning, tiered draft stages, attachment preparation. The
	// gateway does not queue (no capacity is refused at once), so this is its whole wait.
	latDispatch = "p2p_gateway_inference_dispatch_seconds"
	// From accepting a streamed request to writing its first token to the client.
	latFirstToken = "p2p_gateway_time_to_first_token_seconds"
	// One streamed node attempt: from sending the request to the first chunk read back
	// (network both ways, the node's own queue, model load and prompt evaluation).
	latNodeFirstChunk = "p2p_gateway_node_first_chunk_seconds"
	// Reported by the node (Ollama's load_duration and prompt_eval_duration).
	latNodeLoad       = "p2p_gateway_node_load_seconds"
	latNodePromptEval = "p2p_gateway_node_prompt_eval_seconds"
	// Reported by the node: eval_count / eval_duration of an answer.
	latTokenRate = "p2p_gateway_generation_tokens_per_second"
)

// latencyFamilies is the render order with the help text of each latency metric.
var latencyFamilies = []struct{ name, help string }{
	{latDispatch, "Time from accepting an inference request to handing its final stage to a node: slot reservation, planning, tiered draft stages, attachments. The gateway refuses rather than queues."},
	{latFirstToken, "Streamed requests: time from accepting the request to writing the first token to the client, by the cluster of the node that answered."},
	{latNodeFirstChunk, "Streamed node attempts: time from sending the request to the first chunk read back, by cluster (network, node queue, model load, prompt evaluation)."},
	{latNodeLoad, "Model load time reported by the node (Ollama load_duration), by cluster. Node-reported, clamped."},
	{latNodePromptEval, "Prompt evaluation time reported by the node (Ollama prompt_eval_duration), by cluster. Node-reported, clamped."},
	{latTokenRate, "Generation speed reported by the node (eval_count / eval_duration), by cluster. Node-reported, clamped."},
}

// maxLatencySeries caps distinct {metric, cluster} series. Cluster names come from
// GATEWAY_CLUSTERS (at most 16) plus "distributed", so the cap is only a backstop (CWE-400).
const maxLatencySeries = 128

// Metrics holds the gateway's counters. All methods are safe for concurrent use.
type Metrics struct {
	mu           sync.Mutex
	requests     map[[2]string]uint64 // {route class, status class}
	durations    map[string]*histogram
	errors       map[string]uint64 // error code -> count
	authFailures uint64
	latency      map[[2]string]*histogram // {latency metric, cluster or ""}
	// nexusTokens sums the NEXUS Engine token ledger by cluster: [0] original, [1] packed (ADR-054 C2).
	nexusTokens map[string]*[2]float64
	// jobMoves counts running-job failover outcomes (job_failover.go).
	jobMoves map[string]uint64
}

func newMetrics() *Metrics {
	return &Metrics{requests: map[[2]string]uint64{}, durations: map[string]*histogram{}, errors: map[string]uint64{},
		latency: map[[2]string]*histogram{}, nexusTokens: map[string]*[2]float64{}}
}

// observeNexusTokens adds one NEXUS Engine token ledger (already validated, nexusTokensOf) to the cluster's sums.
// SECURITY: cluster names are the gateway's own and the series count is capped (CWE-400).
func (m *Metrics) observeNexusTokens(cluster string, original, packed float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.nexusTokens[cluster]
	if s == nil {
		if len(m.nexusTokens) >= maxLatencySeries {
			return
		}
		s = &[2]float64{}
		m.nexusTokens[cluster] = s
	}
	s[0] += original
	s[1] += packed
}

// observeLatency records one latency sample. cluster is "" for unlabelled metrics. A value
// that is negative, NaN or infinite is dropped; node-reported values are clamped by the caller.
//
// SECURITY: cluster label values are the gateway's own cluster names, never request data, and
// the series count is capped (CWE-400).
func (m *Metrics) observeLatency(name, cluster string, v float64) {
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{name, cluster}
	h := m.latency[k]
	if h == nil {
		if len(m.latency) >= maxLatencySeries {
			return // SECURITY: bounded series set (CWE-400)
		}
		h = &histogram{}
		if name == latTokenRate {
			h.bounds = tokenRateBuckets
		}
		m.latency[k] = h
	}
	h.observe(v)
}

// observeRequest records one finished request.
func (m *Metrics) observeRequest(route string, status int, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[[2]string{route, statusClass(status)}]++
	h := m.durations[route]
	if h == nil {
		h = &histogram{}
		m.durations[route] = h
	}
	h.observe(d.Seconds())
}

// observeError records an API error code (the gateway's own constants, never request data).
func (m *Metrics) observeError(code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, seen := m.errors[code]; !seen && len(m.errors) >= maxErrorCodes {
		code = "other" // SECURITY: bounded label set (CWE-400)
	}
	m.errors[code]++
}

// observeJobMove counts one running-job failover event by outcome (the fixed words of job_failover.go).
// SECURITY: the label set is the gateway's own constants, bounded (CWE-400).
func (m *Metrics) observeJobMove(outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.jobMoves == nil {
		m.jobMoves = map[string]uint64{}
	}
	m.jobMoves[outcome]++
}

func (m *Metrics) observeAuthFailure() {
	m.mu.Lock()
	m.authFailures++
	m.mu.Unlock()
}

// statusWriter records the status code a handler sends, for the request metrics. It forwards
// Flush (used by streaming responses) and supports http.ResponseController via Unwrap.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// serveMetrics answers GET /metrics. It exists only when GATEWAY_METRICS_TOKEN is set, and
// only that token is accepted (not API keys, not the admin key).
func (g *Gateway) serveMetrics(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.Cfg.MetricsToken == "" {
		return newErr(404, "not found", "not_found") // SECURITY: disabled unless configured (deny by default)
	}
	// SECURITY: constant-time comparison (CWE-208); failures feed the per-IP lockout (CWE-307).
	if !SafeEqual(bearer(r), g.Cfg.MetricsToken) {
		g.fails.Failure(ip)
		g.metrics.observeAuthFailure()
		return newErr(401, "invalid or missing metrics token", "unauthenticated")
	}
	g.fails.Success(ip)
	var b strings.Builder
	g.writeMetrics(&b)
	h := w.Header()
	h.Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, b.String())
	return nil
}

// writeMetrics renders every metric in a stable order (sorted label values).
func (g *Gateway) writeMetrics(b *strings.Builder) {
	family := func(name, typ, help string) {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}

	m := g.metrics
	m.mu.Lock()
	reqKeys := make([][2]string, 0, len(m.requests))
	for k := range m.requests {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool {
		if reqKeys[i][0] != reqKeys[j][0] {
			return reqKeys[i][0] < reqKeys[j][0]
		}
		return reqKeys[i][1] < reqKeys[j][1]
	})
	family("p2p_gateway_http_requests_total", "counter", "HTTP requests by route class and status class.")
	for _, k := range reqKeys {
		fmt.Fprintf(b, "p2p_gateway_http_requests_total{route=%q,code=%q} %d\n", k[0], k[1], m.requests[k])
	}
	routes := make([]string, 0, len(m.durations))
	for r := range m.durations {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	family("p2p_gateway_http_request_duration_seconds", "histogram", "HTTP request duration by route class, including streamed responses.")
	for _, r := range routes {
		writeHistogram(b, "p2p_gateway_http_request_duration_seconds", fmt.Sprintf("route=%q", r), m.durations[r])
	}
	codes := make([]string, 0, len(m.errors))
	for c := range m.errors {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	family("p2p_gateway_errors_total", "counter", "API errors returned, by error code (for example rate_limit_exceeded, concurrency_limit, shared_state_unavailable).")
	for _, c := range codes {
		fmt.Fprintf(b, "p2p_gateway_errors_total{code=%q} %d\n", c, m.errors[c])
	}
	family("p2p_gateway_auth_failures_total", "counter", "Requests with a missing or wrong API key, admin key or metrics token.")
	fmt.Fprintf(b, "p2p_gateway_auth_failures_total %d\n", m.authFailures)
	family("p2p_gateway_job_moves_total", "counter", "Running-job failover events by outcome (moved, exhausted, restart_required, skipped_trust, skipped_digest).")
	moveOutcomes := make([]string, 0, len(m.jobMoves))
	for o := range m.jobMoves {
		moveOutcomes = append(moveOutcomes, o)
	}
	sort.Strings(moveOutcomes)
	for _, o := range moveOutcomes {
		fmt.Fprintf(b, "p2p_gateway_job_moves_total{outcome=%q} %d\n", o, m.jobMoves[o])
	}
	for _, f := range latencyFamilies {
		family(f.name, "histogram", f.help)
		clusters := []string{}
		for k := range m.latency {
			if k[0] == f.name {
				clusters = append(clusters, k[1])
			}
		}
		sort.Strings(clusters)
		for _, c := range clusters {
			labels := ""
			if c != "" {
				labels = fmt.Sprintf("cluster=%q", c)
			}
			writeHistogram(b, f.name, labels, m.latency[[2]string{f.name, c}])
		}
	}
	nxClusters := make([]string, 0, len(m.nexusTokens))
	for c := range m.nexusTokens {
		nxClusters = append(nxClusters, c)
	}
	sort.Strings(nxClusters)
	family("p2p_gateway_nexus_prompt_tokens_total", "counter", "Prompt tokens of calls served through a NEXUS Engine proxy, before (original) and after (packed) its context packing, by cluster. Node-reported (x-nexus-* headers), validated.")
	for _, c := range nxClusters {
		s := m.nexusTokens[c]
		fmt.Fprintf(b, "p2p_gateway_nexus_prompt_tokens_total{cluster=%q,kind=\"original\"} %s\n", c, formatFloat(s[0]))
		fmt.Fprintf(b, "p2p_gateway_nexus_prompt_tokens_total{cluster=%q,kind=\"packed\"} %s\n", c, formatFloat(s[1]))
	}
	m.mu.Unlock()

	g.mu.Lock()
	inflight := g.globalIn
	g.mu.Unlock()
	family("p2p_gateway_inflight_requests", "gauge", "Inference requests running on this replica.")
	fmt.Fprintf(b, "p2p_gateway_inflight_requests %d\n", inflight)

	online, total := g.Reg.NodeCounts()
	family("p2p_gateway_nodes", "gauge", "Nodes known to this replica, by state.")
	fmt.Fprintf(b, "p2p_gateway_nodes{state=\"online\"} %d\n", online)
	fmt.Fprintf(b, "p2p_gateway_nodes{state=\"offline\"} %d\n", total-online)
	g.writeSchedulerMetrics(b, family)

	shared := 0
	if g.shared != nil {
		shared = 1
	}
	family("p2p_gateway_shared_state_enabled", "gauge", "1 when rate limits, keys and usage are shared through Redis (GATEWAY_REDIS_URL).")
	fmt.Fprintf(b, "p2p_gateway_shared_state_enabled %d\n", shared)
	g.writeMissionMetrics(b, family)
	g.writeTraceMetrics(b, family)
	family("p2p_gateway_build_info", "gauge", "Gateway version.")
	fmt.Fprintf(b, "p2p_gateway_build_info{version=%q} 1\n", Version)
	family("p2p_gateway_start_time_seconds", "gauge", "Start time of this replica, Unix seconds.")
	fmt.Fprintf(b, "p2p_gateway_start_time_seconds %d\n", g.started.Unix())
	family("go_goroutines", "gauge", "Goroutines in this process.")
	fmt.Fprintf(b, "go_goroutines %d\n", runtime.NumGoroutine())
}

// formatFloat prints a float the way Prometheus expects (no exponent for typical values).
func formatFloat(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.6f", v), "0"), ".")
}

// writeMissionMetrics renders the experimental missions (missions.go) when they are on. Labels come
// from fixed sets (kind, state), never from ids or text, so cardinality stays bounded (CWE-400).
func (g *Gateway) writeMissionMetrics(b *strings.Builder, family func(name, typ, help string)) {
	s := g.missions
	if s == nil {
		return
	}
	kinds, states := []string{missionImprove, missionAutopilot}, []string{missionRunning, missionPaused, missionStopped, missionCompleted}
	count := map[[2]string]int{}
	var cycles, tokens int64
	var toolCalls int
	props := map[string]int{}
	s.mu.Lock()
	for _, m := range s.f.Missions {
		count[[2]string{m.Kind, m.State}]++
		cycles += int64(m.Cycle)
		tokens += m.Tokens
		toolCalls += m.ToolCalls
	}
	for _, l := range s.f.Props {
		for _, p := range l {
			props[p.view()["state"].(string)]++
		}
	}
	disabled := s.f.Disabled
	s.mu.Unlock()
	family("p2p_gateway_missions", "gauge", "Experimental missions by kind and state.")
	for _, k := range kinds {
		for _, st := range states {
			fmt.Fprintf(b, "p2p_gateway_missions{kind=%q,state=%q} %d\n", k, st, count[[2]string{k, st}])
		}
	}
	family("p2p_gateway_mission_cycles_total", "counter", "Cycles run by stored missions.")
	fmt.Fprintf(b, "p2p_gateway_mission_cycles_total %d\n", cycles)
	family("p2p_gateway_mission_tokens_total", "counter", "Tokens used by stored missions.")
	fmt.Fprintf(b, "p2p_gateway_mission_tokens_total %d\n", tokens)
	family("p2p_gateway_mission_tool_calls_total", "counter", "Agent tool calls made for stored Autopilot missions.")
	fmt.Fprintf(b, "p2p_gateway_mission_tool_calls_total %d\n", toolCalls)
	family("p2p_gateway_proposals", "gauge", "Auto Improve proposals by state.")
	for _, st := range []string{propNew, propAccepted, propDismissed, propSnoozed} {
		fmt.Fprintf(b, "p2p_gateway_proposals{state=%q} %d\n", st, props[st])
	}
	family("p2p_gateway_experimental_disabled", "gauge", "1 when an administrator has switched experimental features off.")
	off := 0
	if disabled {
		off = 1
	}
	fmt.Fprintf(b, "p2p_gateway_experimental_disabled %d\n", off)
}

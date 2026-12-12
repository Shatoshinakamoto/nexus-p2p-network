package gateway

// tracing.go -- opt-in end-to-end request tracing (OpenTelemetry, OTLP/HTTP JSON).
//
// Purpose: the access log (logging.go) says what happened to one request; a trace says where
// its time went. With GATEWAY_TRACING=otlp the gateway records one span tree per request and
// sends it to an OpenTelemetry collector (Jaeger, Grafana Tempo, the OpenTelemetry Collector,
// a hosted backend). The tree is:
//
//	gateway.request (SERVER)                       one per HTTP request
//	└─ node.attempt (CLIENT)                        one per node tried (failover shows as siblings)
//	   ├─ node.ack_wait                             attached nodes: the signed command waits to be picked up
//	   └─ node.generate                             attached nodes: pickup to the completed event
//	      ├─ backend.load        (node-reported)    Ollama load_duration
//	      ├─ backend.prompt_eval (node-reported)    Ollama prompt_eval_duration
//	      └─ backend.eval        (node-reported)    Ollama eval_duration
//
// Attached nodes (all five node languages) already send their backend timings in the
// completed event (NODE-SPEC 3.3), so their part of the trace needs no change and no
// collector access on the volunteer's computer: the gateway draws those spans from the
// durations, inside the window it measured itself. HTTP-registered nodes and the local
// Ollama receive a W3C `traceparent` header, so a node that traces can join the same trace.
//
// Inputs / trust boundaries:
//   - The client's `traceparent` header is untrusted. By default it is ignored and every
//     request starts a new trace (a client cannot pick trace ids, force sampling or attach its
//     requests to someone else's trace). GATEWAY_TRACING_TRUST_PARENT=true honours it, for a
//     gateway behind the operator's own web front end or proxy; the header is then parsed
//     strictly (W3C Trace Context level 1, version 00 only, lower-case hex, non-zero ids).
//   - Node-reported durations are untrusted: they go through nodeTiming (CWE-20) and are
//     clamped into the window the gateway measured, so a node cannot draw spans outside its
//     own attempt or make the trace claim the gateway was slow.
//   - The collector endpoint is operator configuration (validated in config, CWE-918).
//   - A federation hub's trace context (fed_infer "traceparent", federation_member.go) is
//     untrusted too: the member never continues the hub's trace. It starts its own trace with
//     its own sampling decision and records the hub's attempt only as an OTLP span link, so a
//     hub cannot pick the member's trace ids, force it to sample or write into its traces.
//
// Security controls:
//   - CWE-532 / CWE-359 / CWE-200: a span never holds a prompt, an answer, a tool argument, a
//     header, a query string, a key, a token or a seed. Structurally: attributes can only be set
//     with keys from spanAttrAllow, and every value the gateway sets is one it already logs
//     (route class, status, error code, key id, model, job id, node name and tier). No client
//     IP and no raw path (paths can hold workspace or file names); the access log keeps those.
//     The resource carries the gateway id and version only. Tests send a request with secrets
//     and a prompt through a fake collector and search the exported bytes for them.
//   - CWE-400: spans wait in a bounded buffer (maxTraceBuffer); when the collector is slow or
//     down, new spans are dropped and counted, never queued without limit, and a request never
//     waits for the exporter. Attribute strings are cut to maxSpanAttrLen. Sampling
//     (GATEWAY_TRACING_SAMPLE) bounds the volume further.
//   - CWE-918 / CWE-601: the exporter posts only to the configured endpoint, follows no
//     redirects and reads at most 64 KiB of the answer.
//   - CWE-319 / NIST SC-8: https with certificate verification (Go defaults, TLS 1.2 minimum);
//     plain http only to loopback, a private address or a single-label name (a Compose service
//     on the same host), checked in config.
//   - CWE-113: only the gateway's own, freshly formatted traceparent is sent to nodes.
//   - CWE-330: trace and span ids come from crypto/rand.
//   - Fail open for availability, closed for data: an export error never fails a request, and
//     a tracer that is off records nothing (every method is safe on a nil *tracer / *span).
//
// Dependencies: Go standard library only. The OTLP/HTTP JSON encoding is a stable part of
// the OpenTelemetry protocol (OTLP 1.x); writing the few fields we use avoids pulling the
// OpenTelemetry Go SDK and its dependency tree into the gateway (CLAUDE.md section 2:
// minimise dependencies).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// maxTraceBuffer bounds spans waiting for export (CWE-400). At about 1 KiB each this is
	// a few MiB at most.
	maxTraceBuffer = 4096
	// traceBatch is the most spans in one export request.
	traceBatch = 512
	// maxSpanAttrLen cuts attribute strings (they are escaped by encoding/json; this keeps spans small).
	maxSpanAttrLen = 256
	// traceExportTimeout bounds one export request.
	traceExportTimeout = 10 * time.Second
)

// traceFlushEvery is how often the exporter sends what it has (a variable only so tests can
// slow it down; newTracer reads it once, before the exporter goroutine starts).
var traceFlushEvery = 2 * time.Second

// Span kinds and status codes of OTLP (opentelemetry/proto/trace/v1/trace.proto).
const (
	spanKindInternal = 1
	spanKindServer   = 2
	spanKindClient   = 3

	spanStatusUnset = 0
	spanStatusOK    = 1
	spanStatusError = 2
)

// spanAttrAllow is every attribute key a span may carry. SECURITY: setAttr drops any other
// key, so a future code change cannot put a prompt or a header into a span by accident
// (CWE-532); adding a key here is a reviewed change. Names follow the OpenTelemetry semantic
// conventions where one exists (http.*, gen_ai.*), and the p2p.* namespace otherwise.
var spanAttrAllow = map[string]bool{
	"http.request.method":        true,
	"http.response.status_code":  true,
	"p2p.route":                  true, // fixed route class (classifyRoute), never the raw path
	"p2p.request_id":             true, // the gateway's id, also in the access log and X-Request-Id
	"p2p.error_code":             true, // the gateway's own error codes
	"p2p.key_id":                 true, // API key id, not the key (not a secret; logged too)
	"p2p.job_id":                 true,
	"gen_ai.request.model":       true, // client-chosen model name, cut to 256 bytes
	"p2p.node.name":              true,
	"p2p.node.tier":              true,
	"p2p.node.transport":         true, // http | attached | federation
	"p2p.node_attempts":          true,
	"p2p.ttft_ms":                true,
	"p2p.timing.source":          true, // "node_reported" on spans drawn from a node's numbers
	"gen_ai.usage.output_tokens": true,
	"p2p.outcome":                true, // fixed words: ok | error | busy | canceled
}

type traceID [16]byte
type spanID [8]byte

// spanContext is the W3C trace context of one span.
type spanContext struct {
	trace   traceID
	span    spanID
	sampled bool
}

func (sc spanContext) valid() bool { return sc.trace != traceID{} && sc.span != spanID{} }

// traceparent formats sc as a W3C traceparent header value (version 00).
func (sc spanContext) traceparent() string {
	flags := "00"
	if sc.sampled {
		flags = "01"
	}
	return "00-" + hex.EncodeToString(sc.trace[:]) + "-" + hex.EncodeToString(sc.span[:]) + "-" + flags
}

// parseTraceparent parses a W3C traceparent header strictly: version 00, exactly 55
// characters, lower-case hex, non-zero trace and span ids. Anything else is refused (the
// caller then starts a new trace). SECURITY: input validation of an untrusted header (CWE-20).
func parseTraceparent(h string) (spanContext, bool) {
	var sc spanContext
	if len(h) != 55 || h[0:3] != "00-" || h[35] != '-' || h[52] != '-' {
		return sc, false
	}
	lowerHex := func(s string) bool {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		return true
	}
	if !lowerHex(h[3:35]) || !lowerHex(h[36:52]) || !lowerHex(h[53:55]) {
		return sc, false
	}
	_, _ = hex.Decode(sc.trace[:], []byte(h[3:35]))
	_, _ = hex.Decode(sc.span[:], []byte(h[36:52]))
	fl, _ := strconv.ParseUint(h[53:55], 16, 8)
	sc.sampled = fl&1 == 1
	if !sc.valid() {
		return spanContext{}, false
	}
	return sc, true
}

// spanAttr is one attribute; exactly one of s, i, b is meaningful (kind says which).
type spanAttr struct {
	key  string
	kind byte // 's' string, 'i' int
	s    string
	i    int64
}

// span is one recorded operation. A nil *span (tracing off or not sampled) ignores every call.
type span struct {
	t      *tracer
	sc     spanContext
	parent spanID
	name   string
	kind   int
	start  time.Time
	// link is a related span in another trace (OTLP span link), or the zero value. Only ids,
	// never attributes: set by startLinked for federated work (the hub's node.attempt span).
	link spanContext

	mu     sync.Mutex
	end    time.Time
	attrs  []spanAttr
	status int
	ended  bool
}

// setStr sets a string attribute. SECURITY: keys outside spanAttrAllow are dropped (CWE-532);
// values are cut to maxSpanAttrLen bytes on a UTF-8 boundary.
func (s *span) setStr(key, v string) {
	if s == nil || v == "" || !spanAttrAllow[key] {
		return
	}
	if len(v) > maxSpanAttrLen {
		v = v[:maxSpanAttrLen]
		for len(v) > 0 && !utf8.ValidString(v) { // do not end inside a multi-byte rune
			v = v[:len(v)-1]
		}
	}
	s.mu.Lock()
	if !s.ended {
		s.attrs = append(s.attrs, spanAttr{key: key, kind: 's', s: v})
	}
	s.mu.Unlock()
}

// setInt sets an integer attribute (same key allow-list as setStr).
func (s *span) setInt(key string, v int64) {
	if s == nil || !spanAttrAllow[key] {
		return
	}
	s.mu.Lock()
	if !s.ended {
		s.attrs = append(s.attrs, spanAttr{key: key, kind: 'i', i: v})
	}
	s.mu.Unlock()
}

// setStatus marks the span OK or ERROR. No message: OTLP status messages are free text and
// error texts from nodes are untrusted (CWE-532); p2p.error_code carries the reason instead.
func (s *span) setStatus(code int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

// finish ends the span now. Safe to call more than once; only the first call counts.
func (s *span) finish() { s.finishAt(time.Time{}) }

// finishAt ends the span at t (zero = now) and hands it to the exporter.
func (s *span) finishAt(t time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	if t.IsZero() {
		t = time.Now()
	}
	if t.Before(s.start) {
		t = s.start
	}
	s.end = t
	s.mu.Unlock()
	s.t.enqueue(s)
}

// traceIDString returns the span's trace id in hex, or "" for a nil span.
func (s *span) traceIDString() string {
	if s == nil {
		return ""
	}
	return hex.EncodeToString(s.sc.trace[:])
}

// spanKey is the context key of the current span (or of an unsampled span context).
type spanKey struct{}

// spanCarrier is what the context holds: the current recording span, or only the
// propagated context of an unsampled trace (so the "not sampled" decision travels to nodes).
type spanCarrier struct {
	s  *span
	sc spanContext
}

func spanFrom(ctx context.Context) (spanCarrier, bool) {
	c, ok := ctx.Value(spanKey{}).(spanCarrier)
	return c, ok
}

// currentSpan returns the recording span in ctx, or nil.
func currentSpan(ctx context.Context) *span {
	c, _ := spanFrom(ctx)
	return c.s
}

// tracer records spans and exports them in the background. A nil *tracer is "tracing off".
type tracer struct {
	endpoint    string // full URL of the OTLP/HTTP traces endpoint (.../v1/traces)
	headers     http.Header
	ratio       float64
	trustParent bool
	resource    []spanAttr
	client      *http.Client
	log         *slog.Logger

	mu   sync.Mutex
	buf  []*span
	kick chan struct{}
	stop chan struct{}
	done chan struct{}
	once sync.Once

	exported, dropped, failedBatches atomic.Uint64
}

// newTracer returns nil when tracing is off (cfg.Tracing != "otlp"). It starts the exporter.
func newTracer(cfg Config, log *slog.Logger) *tracer {
	if cfg.Tracing != "otlp" {
		return nil
	}
	t := &tracer{
		endpoint:    otlpTracesURL(cfg.TracingEndpoint),
		headers:     http.Header{},
		ratio:       cfg.TracingSample,
		trustParent: cfg.TracingTrustParent,
		log:         log,
		kick:        make(chan struct{}, 1),
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		resource: []spanAttr{
			{key: "service.name", kind: 's', s: cfg.TracingServiceName},
			{key: "service.version", kind: 's', s: Version},
			{key: "service.instance.id", kind: 's', s: cfg.GatewayID},
		},
		client: &http.Client{
			Timeout: traceExportTimeout,
			// SECURITY: never follow a redirect away from the configured collector (CWE-601, CWE-918).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	for k, v := range cfg.TracingHeaders {
		t.headers.Set(k, v) // SECURITY: validated in config (CWE-113); values are never logged
	}
	// Read the interval here, not in the goroutine, so a test that changes it never races a running exporter.
	go t.loop(traceFlushEvery)
	return t
}

// otlpTracesURL appends the OTLP/HTTP traces path to a base endpoint, as the OpenTelemetry
// OTEL_EXPORTER_OTLP_ENDPOINT rule does, unless the URL already ends with it.
func otlpTracesURL(base string) string {
	base = strings.TrimRight(base, "/")
	if strings.HasSuffix(base, "/v1/traces") {
		return base
	}
	return base + "/v1/traces"
}

// newSpanID and newTraceID return fresh, non-zero ids from crypto/rand (CWE-330).
func newSpanID() spanID {
	var s spanID
	for s == (spanID{}) {
		_, _ = rand.Read(s[:])
	}
	return s
}

func newTraceID() traceID {
	var t traceID
	for t == (traceID{}) {
		_, _ = rand.Read(t[:])
	}
	return t
}

// sampledByRatio is OpenTelemetry's TraceIdRatioBased rule: the low 8 bytes of the trace id,
// read as a big-endian number, below ratio * 2^63 are sampled. Same id, same decision.
func sampledByRatio(id traceID, ratio float64) bool {
	if ratio >= 1 {
		return true
	}
	if ratio <= 0 {
		return false
	}
	bound := uint64(ratio * (1 << 63))
	return binary.BigEndian.Uint64(id[8:])>>1 < bound
}

// startRequest starts the SERVER span of one HTTP request and returns the request with the
// span in its context. With tracing off it returns r and nil.
func (t *tracer) startRequest(r *http.Request, route string) (*http.Request, *span) {
	if t == nil {
		return r, nil
	}
	var parent spanContext
	if t.trustParent {
		// SECURITY: only when the operator trusts the front end (default off); strict parse (CWE-20).
		parent, _ = parseTraceparent(r.Header.Get("traceparent"))
	}
	sc := spanContext{span: newSpanID()}
	var parentSpan spanID
	if parent.valid() {
		sc.trace, sc.sampled, parentSpan = parent.trace, parent.sampled, parent.span
	} else {
		sc.trace = newTraceID()
		sc.sampled = sampledByRatio(sc.trace, t.ratio)
	}
	carrier := spanCarrier{sc: sc}
	if sc.sampled {
		carrier.s = &span{t: t, sc: sc, parent: parentSpan, name: "gateway.request " + route,
			kind: spanKindServer, start: time.Now()}
		carrier.s.setStr("http.request.method", cutMethod(r.Method))
		carrier.s.setStr("p2p.route", route)
	}
	return r.WithContext(context.WithValue(r.Context(), spanKey{}, carrier)), carrier.s
}

// startLinked starts the SERVER span of work that did not come in as an HTTP request to this
// gateway (a federation hub's fed_infer, federation_member.go) and returns ctx with it. The span
// is the root of a new trace with this gateway's own sampling decision; link, when valid, is
// recorded as an OTLP span link only. With tracing off it returns ctx and nil.
//
// SECURITY: the linked context is never continued: its trace id, parent and sampled flag do not
// become this trace's (CWE-345, NIST AU-10), so the caller cannot force sampling here (CWE-400)
// or attach this gateway's spans to a trace it chose.
func (t *tracer) startLinked(ctx context.Context, name string, link spanContext) (context.Context, *span) {
	if t == nil {
		return ctx, nil
	}
	sc := spanContext{trace: newTraceID(), span: newSpanID()}
	sc.sampled = sampledByRatio(sc.trace, t.ratio)
	carrier := spanCarrier{sc: sc}
	if sc.sampled {
		carrier.s = &span{t: t, sc: sc, name: name, kind: spanKindServer, start: time.Now()}
		if link.valid() {
			carrier.s.link = link
		}
	}
	return context.WithValue(ctx, spanKey{}, carrier), carrier.s
}

// startContinued starts the SERVER span of work another replica of the same deployment sent through the replica
// relay (GATEWAY_RELAY_TRACE_JOIN, PRC-B-41, shared_relay.go serve) as a child of parent, so the home replica's spans
// (node.ack_wait, node.generate, backend.*) join the caller's trace. The parent's sampling decision is kept: the
// caller already made it. With tracing off, an invalid parent or an unsampled one it returns ctx and nil.
//
// SECURITY: only called with a parent read from an HMAC-checked forward request (CWE-345): a party without the
// deployment's node key cannot choose trace ids or force sampling here. Clients' traceparent headers never reach
// this path (they stay governed by GATEWAY_TRACING_TRUST_PARENT in startRequest).
func (t *tracer) startContinued(ctx context.Context, name string, parent spanContext) (context.Context, *span) {
	if t == nil || !parent.valid() {
		return ctx, nil
	}
	sc := spanContext{trace: parent.trace, span: newSpanID(), sampled: parent.sampled}
	carrier := spanCarrier{sc: sc}
	if sc.sampled {
		carrier.s = &span{t: t, sc: sc, parent: parent.span, name: name, kind: spanKindServer, start: time.Now()}
	}
	return context.WithValue(ctx, spanKey{}, carrier), carrier.s
}

// cutMethod keeps standard method names and maps anything else to "_OTHER" (the semantic
// convention), so a client cannot put arbitrary text into the span.
func cutMethod(m string) string {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		return m
	}
	return "_OTHER"
}

// startChild starts a child span of the span in ctx. It returns ctx unchanged and nil when
// there is no recording span. kind is spanKindInternal or spanKindClient.
func (t *tracer) startChild(ctx context.Context, name string, kind int) (context.Context, *span) {
	if t == nil {
		return ctx, nil
	}
	c, ok := spanFrom(ctx)
	if !ok || c.s == nil {
		return ctx, nil
	}
	s := &span{t: t, sc: spanContext{trace: c.sc.trace, span: newSpanID(), sampled: true},
		parent: c.sc.span, name: name, kind: kind, start: time.Now()}
	return context.WithValue(ctx, spanKey{}, spanCarrier{s: s, sc: s.sc}), s
}

// childAt starts a child span of parent at a known start time (spans drawn from durations a
// node reported); the caller sets attributes and ends it with finishAt. Nil-safe.
func (t *tracer) childAt(parent *span, name string, start time.Time) *span {
	if t == nil || parent == nil {
		return nil
	}
	s := &span{t: t, sc: spanContext{trace: parent.sc.trace, span: newSpanID(), sampled: true},
		parent: parent.sc.span, name: name, kind: spanKindInternal, start: start}
	return s
}

// injectTraceparent sets the traceparent header for an outgoing request from the context:
// the current span's context, or the unsampled context so the node also skips recording.
// SECURITY: the value is formatted here from binary ids, never copied from a client (CWE-113).
func injectTraceparent(ctx context.Context, h http.Header) {
	if c, ok := spanFrom(ctx); ok && c.sc.valid() {
		h.Set("traceparent", c.sc.traceparent())
	}
}

// enqueue adds a finished span to the export buffer, or drops it when the buffer is full.
func (t *tracer) enqueue(s *span) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if len(t.buf) >= maxTraceBuffer {
		t.mu.Unlock()
		t.dropped.Add(1) // SECURITY: bounded memory when the collector is slow or down (CWE-400)
		return
	}
	t.buf = append(t.buf, s)
	full := len(t.buf) >= traceBatch
	t.mu.Unlock()
	if full {
		select {
		case t.kick <- struct{}{}:
		default:
		}
	}
}

// loop sends batches every `every` (traceFlushEvery at start), sooner when a batch is full, until close.
func (t *tracer) loop(every time.Duration) {
	defer close(t.done)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-t.stop:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.flush(ctx)
			cancel()
			return
		case <-tick.C:
		case <-t.kick:
		}
		t.flush(context.Background())
	}
}

// flush exports everything buffered, one batch at a time.
func (t *tracer) flush(ctx context.Context) {
	for {
		t.mu.Lock()
		n := min(len(t.buf), traceBatch)
		if n == 0 {
			t.mu.Unlock()
			return
		}
		batch := append([]*span(nil), t.buf[:n]...)
		t.buf = append(t.buf[:0], t.buf[n:]...)
		t.mu.Unlock()
		if err := t.export(ctx, batch); err != nil {
			t.failedBatches.Add(1)
			t.dropped.Add(uint64(len(batch)))
			// SECURITY: the error names the failure class only, never headers (they may hold the
			// collector's credential) or the body (CWE-532).
			if t.log != nil {
				t.log.Warn("trace export failed", "spans", len(batch), "error", err.Error())
			}
			return // try again on the next tick; spans of this batch are counted as dropped
		}
		t.exported.Add(uint64(len(batch)))
	}
}

// export posts one batch as OTLP/HTTP JSON.
func (t *tracer) export(ctx context.Context, batch []*span) error {
	body, err := json.Marshal(t.encode(batch))
	if err != nil {
		return errors.New("encode")
	}
	ctx, cancel := context.WithTimeout(ctx, traceExportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("bad endpoint")
	}
	for k, v := range t.headers {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return errors.New("collector unreachable")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // SECURITY: bounded read (CWE-400)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New("collector answered " + strconv.Itoa(resp.StatusCode))
	}
	return nil
}

// close stops the exporter after a last flush (at most about 5 s). Nil-safe, idempotent.
func (t *tracer) close() {
	if t == nil {
		return
	}
	t.once.Do(func() { close(t.stop) })
	<-t.done
}

// stats returns exported spans, dropped spans and failed export requests.
func (t *tracer) stats() (exported, dropped, failed uint64) {
	if t == nil {
		return 0, 0, 0
	}
	return t.exported.Load(), t.dropped.Load(), t.failedBatches.Load()
}

// OTLP/JSON shapes (opentelemetry-proto, JSON mapping: ids as hex, 64-bit numbers as strings).
type otlpValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
}
type otlpKV struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}
type otlpSpan struct {
	TraceID      string     `json:"traceId"`
	SpanID       string     `json:"spanId"`
	ParentSpanID string     `json:"parentSpanId,omitempty"`
	Name         string     `json:"name"`
	Kind         int        `json:"kind"`
	Start        string     `json:"startTimeUnixNano"`
	End          string     `json:"endTimeUnixNano"`
	Attributes   []otlpKV   `json:"attributes,omitempty"`
	Links        []otlpLink `json:"links,omitempty"`
	Status       otlpStatus `json:"status"`
}

// otlpLink is an OTLP span link: ids only (no attributes, no trace state).
type otlpLink struct {
	TraceID string `json:"traceId"`
	SpanID  string `json:"spanId"`
}
type otlpStatus struct {
	Code int `json:"code,omitempty"`
}
type otlpScopeSpans struct {
	Scope struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}
type otlpResourceSpans struct {
	Resource struct {
		Attributes []otlpKV `json:"attributes"`
	} `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}
type otlpTraces struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

func otlpAttrs(as []spanAttr) []otlpKV {
	out := make([]otlpKV, 0, len(as))
	for _, a := range as {
		kv := otlpKV{Key: a.key}
		if a.kind == 'i' {
			v := strconv.FormatInt(a.i, 10)
			kv.Value.IntValue = &v
		} else {
			v := a.s
			kv.Value.StringValue = &v
		}
		out = append(out, kv)
	}
	return out
}

// encode builds the OTLP request for one batch.
func (t *tracer) encode(batch []*span) otlpTraces {
	ss := otlpScopeSpans{Spans: make([]otlpSpan, 0, len(batch))}
	ss.Scope.Name, ss.Scope.Version = "p2p-ai-gateway", Version
	for _, s := range batch {
		s.mu.Lock()
		os := otlpSpan{
			TraceID: hex.EncodeToString(s.sc.trace[:]), SpanID: hex.EncodeToString(s.sc.span[:]),
			Name: s.name, Kind: s.kind,
			Start: strconv.FormatInt(s.start.UnixNano(), 10), End: strconv.FormatInt(s.end.UnixNano(), 10),
			Attributes: otlpAttrs(s.attrs), Status: otlpStatus{Code: s.status},
		}
		if s.parent != (spanID{}) {
			os.ParentSpanID = hex.EncodeToString(s.parent[:])
		}
		if s.link.valid() {
			os.Links = []otlpLink{{TraceID: hex.EncodeToString(s.link.trace[:]), SpanID: hex.EncodeToString(s.link.span[:])}}
		}
		s.mu.Unlock()
		ss.Spans = append(ss.Spans, os)
	}
	rs := otlpResourceSpans{ScopeSpans: []otlpScopeSpans{ss}}
	rs.Resource.Attributes = otlpAttrs(t.resource)
	return otlpTraces{ResourceSpans: []otlpResourceSpans{rs}}
}

// ---- configuration checks (called from config.go) ----

// validHeaderName reports whether n is an HTTP token (RFC 9110 field name), 1-64 characters.
func validHeaderName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// parseTracingHeaders reads GATEWAY_TRACING_HEADERS(_FILE): "Name=value" pairs separated by
// commas or newlines (the OTEL_EXPORTER_OTLP_HEADERS form). SECURITY: names must be HTTP
// tokens and values printable ASCII without CR/LF (CWE-113); Host, Content-Type and
// Content-Length are refused (they would change where or how the batch is sent).
func parseTracingHeaders(v string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, ok := strings.Cut(part, "=")
		name, val = strings.TrimSpace(name), strings.TrimSpace(val)
		if !ok || !validHeaderName(name) || val == "" || len(val) > 4096 {
			return nil, errors.New("GATEWAY_TRACING_HEADERS must be Name=value pairs")
		}
		for i := 0; i < len(val); i++ {
			if val[i] < 0x20 || val[i] > 0x7e {
				return nil, errors.New("GATEWAY_TRACING_HEADERS values must be printable ASCII")
			}
		}
		switch strings.ToLower(name) {
		case "host", "content-type", "content-length", "transfer-encoding", "traceparent":
			return nil, errors.New("GATEWAY_TRACING_HEADERS may not set " + strings.ToLower(name))
		}
		if len(out) >= 16 {
			return nil, errors.New("GATEWAY_TRACING_HEADERS: at most 16 headers")
		}
		out[name] = val
	}
	return out, nil
}

// validTracingEndpoint checks GATEWAY_TRACING_ENDPOINT. SECURITY (CWE-918, CWE-319): an
// absolute http(s) URL with a host, no user info, query or fragment. Plain http is allowed
// only to loopback, a private or link-local IP address, or a single-label host name (a
// Compose service such as "jaeger"), where the spans do not cross the internet; anything else
// needs https, so span data and any collector credential are encrypted in transit.
func validTracingEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return errors.New("GATEWAY_TRACING_ENDPOINT must be an http(s) URL such as http://jaeger:4318")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > 512 {
		return errors.New("GATEWAY_TRACING_ENDPOINT may not hold user info, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				return nil
			}
		} else if host == "localhost" || (host != "" && !strings.Contains(host, ".")) {
			return nil
		}
		return errors.New("GATEWAY_TRACING_ENDPOINT needs https unless the collector is on this host or a private network")
	}
	return errors.New("GATEWAY_TRACING_ENDPOINT must start with http:// or https://")
}

// validTracingConfig checks every tracing setting (called from validateRules).
func (c *Config) validTracingConfig() error {
	switch c.Tracing {
	case "", "off":
		return nil
	case "otlp":
	default:
		return errors.New("GATEWAY_TRACING must be off or otlp")
	}
	if c.TracingEndpoint == "" {
		return errors.New("GATEWAY_TRACING=otlp requires GATEWAY_TRACING_ENDPOINT")
	}
	if err := validTracingEndpoint(c.TracingEndpoint); err != nil {
		return err
	}
	if !(c.TracingSample >= 0 && c.TracingSample <= 1) { // also refuses NaN
		return errors.New("GATEWAY_TRACING_SAMPLE must be 0..1")
	}
	if !clientRequestIDRe.MatchString(c.TracingServiceName) {
		return errors.New("GATEWAY_TRACING_SERVICE_NAME must be 1-64 characters of A-Z a-z 0-9 . _ : -")
	}
	return nil
}

// ---- hooks used by server.go and node_attach.go ----

// endRequestSpan copies what the access log knows into the request's span and ends it.
// The values are the same ones logAccess writes (none is a secret, CWE-532).
func (g *Gateway) endRequestSpan(sp *span, ri *reqInfo, status int) {
	if sp == nil {
		return
	}
	if status == 0 {
		status = http.StatusOK
	}
	sp.setInt("http.response.status_code", int64(status))
	ri.mu.Lock()
	id, keyID, code, jobID, model := ri.id, ri.keyID, ri.errCode, ri.jobID, ri.model
	node, tier, attempts, ttft := ri.node, ri.tier, ri.nodeAttempts, ri.ttft
	ri.mu.Unlock()
	sp.setStr("p2p.request_id", id)
	sp.setStr("p2p.key_id", keyID)
	sp.setStr("p2p.error_code", code)
	sp.setStr("p2p.job_id", jobID)
	sp.setStr("gen_ai.request.model", model)
	sp.setStr("p2p.node.name", node)
	sp.setStr("p2p.node.tier", tier)
	if attempts > 0 {
		sp.setInt("p2p.node_attempts", int64(attempts))
	}
	if ttft > 0 {
		sp.setInt("p2p.ttft_ms", ttft.Milliseconds())
	}
	// Server spans: 5xx is an error, 4xx is the client's (OpenTelemetry HTTP conventions).
	if status >= 500 {
		sp.setStatus(spanStatusError)
	}
	sp.finish()
}

// nodeTransport names how the gateway reaches n (a fixed word for p2p.node.transport).
func nodeTransport(n *Node) string {
	switch {
	case n.fedMember != "":
		return "federation"
	case n.Attached && n.relayHome != "":
		return "relay"
	case n.Attached:
		return "attached"
	}
	return "http"
}

// startNodeAttempt starts the CLIENT span of one node attempt. The caller ends it with
// endNodeAttempt (on error) or by wrapping the response body (traceBody).
func (g *Gateway) startNodeAttempt(ctx context.Context, n *Node) (context.Context, *span) {
	ctx, sp := g.tracer.startChild(ctx, "node.attempt", spanKindClient)
	sp.setStr("p2p.node.name", n.Name)
	sp.setStr("p2p.node.tier", n.Cluster)
	sp.setStr("p2p.node.transport", nodeTransport(n))
	return ctx, sp
}

// endNodeAttempt ends an attempt span from the node's answer: 200 is ok, 429 or the busy
// marker of busyResponse (the node is full) is "busy", anything else an error. The span
// stays open until the body is closed, so streamed answers are measured to their end.
func endNodeAttempt(sp *span, resp *http.Response, err error) *http.Response {
	if sp == nil {
		return resp
	}
	switch {
	case err != nil:
		outcome := "error"
		if errors.Is(err, context.Canceled) {
			outcome = "canceled"
		}
		sp.setStr("p2p.outcome", outcome)
		sp.setStatus(spanStatusError)
		sp.finish()
		return resp
	case resp == nil:
		sp.finish()
		return resp
	}
	sp.setInt("http.response.status_code", int64(resp.StatusCode))
	switch {
	case resp.StatusCode == 200:
		sp.setStr("p2p.outcome", "ok")
	case resp.StatusCode == 429 || resp.Header.Get(nodeBusyHeader) != "":
		sp.setStr("p2p.outcome", "busy")
	default:
		sp.setStr("p2p.outcome", "error")
		sp.setStatus(spanStatusError)
	}
	if resp.Body == nil {
		sp.finish()
		return resp
	}
	resp.Body = &traceBody{ReadCloser: resp.Body, sp: sp}
	return resp
}

// traceBody ends its span when the body is closed (the gateway closes every node body).
type traceBody struct {
	io.ReadCloser
	sp *span
}

func (b *traceBody) Close() error {
	err := b.ReadCloser.Close()
	b.sp.finish()
	return err
}

// traceAttachedRun records the attached node's part of an attempt: the wait for the node to
// pick the signed command up (sent..acked) and the run (acked..done), with the backend stages
// the node reported in its completed event drawn inside the run, ending at done.
//
// SECURITY: the node's numbers are untrusted (CWE-20). They pass nodeTiming (whole numbers
// in [0, 2^53-1]) and each stage is clamped so that no span starts before the gateway saw the
// acknowledgement: a node cannot draw spans outside the window the gateway measured itself.
func (g *Gateway) traceAttachedRun(ctx context.Context, sent, acked, done time.Time, final Map) {
	attempt := currentSpan(ctx)
	if g.tracer == nil || attempt == nil || acked.IsZero() {
		return
	}
	if w := g.tracer.childAt(attempt, "node.ack_wait", sent); w != nil {
		w.finishAt(acked)
	}
	if done.IsZero() || done.Before(acked) {
		return
	}
	run := g.tracer.childAt(attempt, "node.generate", acked)
	if final != nil {
		if n := clampNum(final["tokens"], 1e9); n > 0 {
			run.setInt("gen_ai.usage.output_tokens", int64(n))
		}
	}
	// Backwards from done: eval ends at done, prompt evaluation before it, load before that.
	end := done
	for _, st := range []struct{ field, name string }{
		{"eval_duration", "backend.eval"}, {"prompt_eval_duration", "backend.prompt_eval"}, {"load_duration", "backend.load"},
	} {
		ns, ok := nodeTiming(final[st.field])
		if final == nil || !ok || ns <= 0 {
			continue
		}
		start := end.Add(-time.Duration(ns))
		if start.Before(acked) {
			start = acked
		}
		b := g.tracer.childAt(run, st.name, start)
		b.setStr("p2p.timing.source", "node_reported")
		b.finishAt(end)
		end = start
	}
	run.finishAt(done)
}

// writeTraceMetrics adds the exporter's counters to /metrics (only when tracing is on).
func (g *Gateway) writeTraceMetrics(b *strings.Builder, family func(name, typ, help string)) {
	if g.tracer == nil {
		return
	}
	exported, dropped, failed := g.tracer.stats()
	family("p2p_gateway_trace_spans_exported_total", "counter", "Spans sent to the trace collector (GATEWAY_TRACING=otlp).")
	b.WriteString("p2p_gateway_trace_spans_exported_total " + strconv.FormatUint(exported, 10) + "\n")
	family("p2p_gateway_trace_spans_dropped_total", "counter", "Spans dropped: export buffer full or the collector refused or did not answer.")
	b.WriteString("p2p_gateway_trace_spans_dropped_total " + strconv.FormatUint(dropped, 10) + "\n")
	family("p2p_gateway_trace_export_failures_total", "counter", "Failed export requests to the trace collector.")
	b.WriteString("p2p_gateway_trace_export_failures_total " + strconv.FormatUint(failed, 10) + "\n")
}

package node

// Mock Ollama and mock gateway for tests (stdlib httptest only).

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// containedChildHook is set on Windows (toolhost_windows_test.go): the test binary started
// as a raw AppContainer child runs it instead of the tests.
var containedChildHook func() int

// Deterministic tests: never depend on the host GPU.
func TestMain(m *testing.M) {
	if containedChildHook != nil && os.Getenv("P2P_TEST_CONTAINED_CHILD") == "1" {
		os.Exit(containedChildHook())
	}
	os.Setenv("P2P_NODE_GPU_PROBE", "0")
	// Most tests change the fake backend (setLoaded, a closed server) and read it again at once, so the StatusFresh
	// reuse is off here; ollama_status_test.go turns it on for the tests of that reuse.
	StatusFresh = 0
	os.Exit(m.Run())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func writeND(w http.ResponseWriter, objs ...any) {
	for _, o := range objs {
		b, _ := json.Marshal(o)
		fmt.Fprintf(w, "%s\n", b)
	}
}
func readBody(r *http.Request) map[string]any {
	m := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&m)
	return m
}

type MockOllama struct {
	*httptest.Server
	mu        sync.Mutex
	Installed map[string]string
	Loaded    map[string]bool
	Requests  []map[string]any
	Sizes     map[string]int64 // model name -> /api/tags size in bytes (default 1000)
	// NODE-SPEC 11 tests: ChunkDelay between /api/generate chunks (a slow model), Hang before any answer at all.
	ChunkDelay, Hang time.Duration
	// StreamDone, when set, is called after a slow /api/generate stream has been written to the end.
	StreamDone func()
	// NODE-SPEC 4.1 tests: a streamed /api/pull sends PullEvents (nil = just success) with PullDelay between them.
	// Like Ollama, the model (with /api/tags size PullSize, 0 = 1000) is installed just before the "success" line, so a
	// stream the node closes earlier installs nothing. {"__raw": text} sends text as a line that is not JSON.
	// PullCancelled is set when the mock saw the node close the stream early.
	PullEvents    []map[string]any
	PullDelay     time.Duration
	PullSize      int64
	PullCancelled bool
	// Timings, when set, is added to the final /api/generate chunk (Ollama's load_duration and the
	// other backend timings; NODE-SPEC 3.3 tests).
	Timings map[string]any
	// Embed tests (embed_test.go): /api/embed answers one 3-value vector per input ([len(input), 0.5, -1]) unless
	// EmbedReply (the whole answer) or EmbedStatus is set.
	EmbedReply  map[string]any
	EmbedStatus int
	// EmbedOnly models refuse /api/generate with 400, as Ollama does for embedding models; an /api/embed with
	// keep_alive loads (-1) or unloads (0) them (autoload_test.go).
	EmbedOnly map[string]bool
	// Model info tests (model_info_test.go): /api/show answers ShowReply (default: a llama-like record with a
	// template, a modelfile and tokenizer data the node must drop), or ShowStatus.
	ShowReply  map[string]any
	ShowStatus int
	// PsStatus, when set, is the status of every /api/ps answer (a rate-limited ollama-guard: 429).
	PsStatus int
	// PsCtx, when set, is each loaded model's /api/ps context_length (ADR-048 D32 tests, runtime_hints_test.go).
	PsCtx map[string]int
}

// finalChunk is the done chunk of an /api/generate answer with n tokens. Caller holds m.mu.
func (m *MockOllama) finalChunk(n int) map[string]any {
	ch := map[string]any{"response": "", "done": true, "eval_count": n}
	for k, v := range m.Timings {
		ch[k] = v
	}
	return ch
}

func NewMockOllama(installed map[string]string) *MockOllama {
	m := &MockOllama{Installed: installed, Loaded: map[string]bool{}, Sizes: map[string]int64{}}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		switch {
		case r.URL.Path == "/api/tags":
			l := []any{}
			for n, d := range m.Installed {
				size := int64(1000)
				if s, ok := m.Sizes[n]; ok {
					size = s
				}
				l = append(l, map[string]any{"name": n, "digest": d, "size": size})
			}
			writeJSON(w, map[string]any{"models": l})
		case r.URL.Path == "/api/ps" && m.PsStatus != 0:
			w.WriteHeader(m.PsStatus)
			writeJSON(w, map[string]any{"error": "rate limit"})
		case r.URL.Path == "/api/ps":
			l := []any{}
			for n := range m.Loaded {
				e := map[string]any{"name": n, "digest": m.Installed[n], "size": 1000, "size_vram": 500}
				if c, ok := m.PsCtx[n]; ok {
					e["context_length"] = c
				}
				l = append(l, e)
			}
			writeJSON(w, map[string]any{"models": l})
		case r.URL.Path == "/api/embed":
			b := readBody(r)
			m.Requests = append(m.Requests, map[string]any{"path": r.URL.Path, "body": b})
			if ka, ok := b["keep_alive"]; ok {
				model, _ := b["model"].(string)
				if ka == float64(0) {
					delete(m.Loaded, model)
				} else {
					m.Loaded[model] = true
				}
			}
			if m.EmbedStatus != 0 {
				w.WriteHeader(m.EmbedStatus)
				return
			}
			if m.EmbedReply != nil {
				writeJSON(w, m.EmbedReply)
				return
			}
			in, _ := b["input"].([]any)
			vecs := [][]float64{}
			for _, x := range in {
				s, _ := x.(string)
				vecs = append(vecs, []float64{float64(len(s)), 0.5, -1})
			}
			writeJSON(w, map[string]any{"model": b["model"], "embeddings": vecs, "prompt_eval_count": len(in)})
		case r.URL.Path == "/api/show":
			b := readBody(r)
			m.Requests = append(m.Requests, map[string]any{"path": r.URL.Path, "body": b})
			if m.ShowStatus != 0 {
				w.WriteHeader(m.ShowStatus)
				return
			}
			if m.ShowReply != nil {
				writeJSON(w, m.ShowReply)
				return
			}
			writeJSON(w, map[string]any{"modelfile": "FROM /home/user/.ollama/blobs/x", "template": "{{ .Prompt }}",
				"parameters": "stop x", "license": "text",
				"details": map[string]any{"format": "gguf", "family": "llama", "families": []any{"llama"},
					"parameter_size": "1.2B", "quantization_level": "Q8_0", "parent_model": "/tmp/x"},
				"model_info": map[string]any{"general.architecture": "llama", "general.parameter_count": 1235814432,
					"llama.context_length": 131072, "llama.embedding_length": 2048, "tokenizer.ggml.tokens": []any{"a", "b"},
					"general.basename": "<b>x</b>"},
				"capabilities": []any{"completion", "tools", "admin"}})
		case r.URL.Path == "/api/version":
			writeJSON(w, map[string]any{"version": "mock"})
		case r.URL.Path == "/api/generate":
			b := readBody(r)
			m.Requests = append(m.Requests, map[string]any{"path": r.URL.Path, "body": b})
			model, _ := b["model"].(string)
			if m.EmbedOnly[model] {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]any{"error": "\"" + model + "\" does not support generate"})
				return
			}
			if b["prompt"] == "" {
				if b["keep_alive"] == float64(0) {
					delete(m.Loaded, model)
				} else {
					m.Loaded[model] = true
				}
				writeJSON(w, map[string]any{"done": true})
				return
			}
			words := strings.Split("echo:"+b["prompt"].(string), " ")
			final := m.finalChunk(len(words)) // built while m.mu is held
			if delay, hang := m.ChunkDelay, m.Hang; delay > 0 || hang > 0 {
				// Stream slowly without holding the lock, so /api/ps and other requests still answer.
				m.mu.Unlock()
				defer m.mu.Lock() // taken again so the deferred Unlock above stays balanced
				select {
				case <-time.After(hang):
				case <-r.Context().Done():
					return
				}
				fl, _ := w.(http.Flusher)
				for _, wd := range words {
					if r.Context().Err() != nil {
						return // the node closed the stream
					}
					writeND(w, map[string]any{"response": wd + " ", "done": false})
					if fl != nil {
						fl.Flush()
					}
					time.Sleep(delay)
				}
				writeND(w, final)
				if m.StreamDone != nil {
					m.StreamDone()
				}
				return
			}
			for _, wd := range words {
				writeND(w, map[string]any{"response": wd + " ", "done": false})
			}
			writeND(w, final)
		case r.URL.Path == "/api/chat":
			b := readBody(r)
			if tools, ok := b["tools"].([]any); ok {
				fn := tools[0].(map[string]any)["function"].(map[string]any)["name"]
				writeND(w, map[string]any{"message": map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"function": map[string]any{"name": fn, "arguments": map[string]any{"x": 1}}}}}, "done": false},
					map[string]any{"done": true, "eval_count": 1})
				return
			}
			writeND(w, map[string]any{"message": map[string]any{"content": "hi "}, "done": false}, map[string]any{"message": map[string]any{"content": "there"}, "done": false}, map[string]any{"done": true, "eval_count": 2})
		case r.URL.Path == "/api/pull":
			b := readBody(r)
			m.Requests = append(m.Requests, map[string]any{"path": r.URL.Path, "body": b})
			name, _ := b["model"].(string)
			install := func() {
				m.Installed[name] = strings.Repeat("e", 64)
				if m.PullSize != 0 {
					m.Sizes[name] = m.PullSize
				}
			}
			if b["stream"] != true {
				install()
				writeJSON(w, map[string]any{"status": "success"})
				return
			}
			events, delay := m.PullEvents, m.PullDelay
			if events == nil {
				events = []map[string]any{{"status": "success"}}
			}
			// Stream without holding the lock, so other requests still answer.
			m.mu.Unlock()
			defer m.mu.Lock() // taken again so the deferred Unlock above stays balanced
			fl, _ := w.(http.Flusher)
			for _, ev := range events {
				if r.Context().Err() != nil {
					m.mu.Lock()
					m.PullCancelled = true
					m.mu.Unlock()
					return // the node closed the stream: the download stops, nothing is installed
				}
				if ev["status"] == "success" {
					m.mu.Lock()
					install()
					m.mu.Unlock()
				}
				if raw, ok := ev["__raw"].(string); ok {
					fmt.Fprintf(w, "%s\n", raw) // a line that is not JSON
				} else {
					writeND(w, ev)
				}
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(delay)
			}
		case r.URL.Path == "/api/delete" && r.Method == http.MethodDelete:
			b := readBody(r)
			m.Requests = append(m.Requests, map[string]any{"path": r.URL.Path, "body": b})
			name, _ := b["model"].(string)
			delete(m.Installed, name)
			delete(m.Sizes, name)
			writeJSON(w, map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	return m
}

type MockGateway struct {
	*httptest.Server
	mu           sync.Mutex
	GatewayIDRep string
	// ID is the gateway id the mock signs with and expects in the node's auth (default "gw-1"); a second mock
	// gateway of a multi-upstream test sets another one.
	ID           string
	token        string
	Queue        []Envelope
	RawQueue     []any // sent after Queue as they are: forged or malformed envelopes
	Heartbeats   []map[string]any
	Events       map[string][]map[string]any
	Results      map[string]map[string]any
	Caps         map[string]any
	AuthOK       bool
	sn, cn, npub []byte
	Priv         ed25519.PrivateKey
	Pub          ed25519.PublicKey
	// NODE-SPEC 11 retry tests: answer the next N terminal events / command results with FailStatus.
	FailTerminal, FailResults, FailStatus int
	TerminalAttempts, ResultAttempts      map[string]int
	// Workspace copies (workspace_sync_test.go): Files are served to a node that sends
	// Grant; FileStatus holds statuses to answer first, one per request; Fetches logs ids.
	Files      map[string][]byte
	Grant      string
	FileStatus []int
	Fetches    []string
	// Oversize, when set, appends that many extra bytes to a served file; Written counts
	// the extra bytes the node accepted before it stopped reading.
	Oversize int
	Written  int
	// Changes coming back (workspace_delta_test.go): Uploads holds each received file by
	// the id it was given, UploadPaths its decoded X-P2P-Path; UploadStatus holds statuses
	// to answer first, one per upload.
	Uploads      map[string][]byte
	UploadPaths  map[string]string
	UploadStatus []int
	UploadTries  int
	// Instant pickup (run_hold_test.go): when Hold is set, a heartbeat with wait_ms is answered with held: true
	// after HoldDelay (the lock is released meanwhile), as a gateway that holds heartbeats does.
	Hold      bool
	HoldDelay time.Duration
	// Handle, when set, answers authenticated paths the mock does not know (foreman_test.go: model_call, reports);
	// status 0 means "not handled". Called with g.mu held.
	Handle func(path string, body map[string]any) (int, any)
	// PRC-B-01a (event_seq_test.go): Features go in the auth answer; FailTokens answers the next N non-terminal
	// events with FailStatus after receiving them (a lost answer); Seqs logs each event's "seq" per job (nil when
	// none), copies included.
	Features   []string
	FailTokens int
	Seqs       map[string][]any
	// SlotUpdates are the slot_update messages received.
	SlotUpdates []map[string]any
}

func NewMockGateway() *MockGateway {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := &MockGateway{GatewayIDRep: "gw-1", ID: "gw-1", Events: map[string][]map[string]any{}, Results: map[string]map[string]any{}, Priv: priv, Pub: pub,
		FailStatus: 503, TerminalAttempts: map[string]int{}, ResultAttempts: map[string]int{}}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if r.URL.Path == "/v1/node/files" && r.Method == http.MethodPost {
			g.receive(w, r)
			return
		}
		b := readBody(r)
		switch r.URL.Path {
		case "/v1/node/hello":
			g.sn = make([]byte, 32)
			_, _ = rand.Read(g.sn)
			g.cn, _ = hex.DecodeString(b["client_nonce_hex"].(string))
			g.npub, _ = hex.DecodeString(sub(b, "identity")["public_key_hex"].(string))
			writeJSON(w, map[string]any{"gateway_id": g.GatewayIDRep, "server_nonce_hex": hex.EncodeToString(g.sn)})
			return
		case "/v1/node/auth":
			sig, _ := hex.DecodeString(b["signature_hex"].(string))
			g.AuthOK = VerifySignature(g.npub, AuthBytes(g.cn, g.sn, g.ID), sig)
			if !g.AuthOK {
				w.WriteHeader(401)
				return
			}
			t := make([]byte, 16)
			_, _ = rand.Read(t)
			g.token = hex.EncodeToString(t)
			if len(g.Features) > 0 {
				writeJSON(w, map[string]any{"session_token": g.token, "features": g.Features})
				return
			}
			writeJSON(w, map[string]any{"session_token": g.token})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+g.token {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/v1/node/capabilities":
			g.Caps = b
			writeJSON(w, map[string]any{})
		case "/v1/node/heartbeat":
			g.Heartbeats = append(g.Heartbeats, b)
			_, asked := b["wait_ms"]
			held := g.Hold && asked
			if held && g.HoldDelay > 0 {
				d := g.HoldDelay
				g.mu.Unlock()
				select {
				case <-time.After(d):
				case <-r.Context().Done():
				}
				g.mu.Lock()
			}
			q := make([]any, 0, len(g.Queue)+len(g.RawQueue))
			for _, e := range g.Queue {
				q = append(q, e)
			}
			q = append(q, g.RawQueue...)
			g.Queue, g.RawQueue = nil, nil
			if held {
				writeJSON(w, map[string]any{"commands": q, "held": true})
			} else {
				writeJSON(w, map[string]any{"commands": q})
			}
		case "/v1/node/events":
			if up, ok := b["slot_update"].(map[string]any); ok { // slot_update_v1 (slot_update_test.go)
				g.SlotUpdates = append(g.SlotUpdates, up)
				writeJSON(w, map[string]any{})
				return
			}
			id := b["job_id"].(string)
			ev := b["event"].(map[string]any)
			if g.Seqs == nil {
				g.Seqs = map[string][]any{}
			}
			g.Seqs[id] = append(g.Seqs[id], b["seq"])
			if !isTerminal(ev) && g.FailTokens > 0 {
				g.FailTokens--
				w.WriteHeader(g.FailStatus)
				return
			}
			if isTerminal(ev) {
				g.TerminalAttempts[id]++
				if g.FailTerminal > 0 {
					g.FailTerminal--
					w.WriteHeader(g.FailStatus)
					return
				}
			}
			g.Events[id] = append(g.Events[id], ev)
			writeJSON(w, map[string]any{})
		case "/v1/node/command_result":
			id := b["command_id"].(string)
			g.ResultAttempts[id]++
			if g.FailResults > 0 {
				g.FailResults--
				w.WriteHeader(g.FailStatus)
				return
			}
			g.Results[id] = b
			writeJSON(w, map[string]any{})
		default:
			if g.Handle != nil {
				if st, v := g.Handle(r.URL.Path, b); st != 0 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(st)
					_ = json.NewEncoder(w).Encode(v)
					return
				}
			}
			if id, ok := strings.CutPrefix(r.URL.Path, "/v1/node/files/"); ok && r.Method == http.MethodGet {
				g.Fetches = append(g.Fetches, id)
				if len(g.FileStatus) > 0 {
					st := g.FileStatus[0]
					g.FileStatus = g.FileStatus[1:]
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(st)
					return
				}
				data, ok := g.Files[id]
				if !ok || r.Header.Get("X-P2P-Grant") != g.Grant {
					w.WriteHeader(403)
					return
				}
				if g.Oversize > 0 {
					w.Header().Set("Content-Length", strconv.Itoa(len(data)+g.Oversize))
				}
				_, _ = w.Write(data)
				chunk := make([]byte, 1<<20)
				for g.Written = 0; g.Written < g.Oversize; {
					n, err := w.Write(chunk[:min(len(chunk), g.Oversize-g.Written)])
					g.Written += n
					if err != nil {
						break
					}
				}
				return
			}
			http.NotFound(w, r)
		}
	}))
	return g
}

// receive is the mock of POST /v1/node/files: it checks the session, the grant, the length
// and the digest like the gateway does. Caller holds g.mu.
func (g *MockGateway) receive(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+g.token {
		w.WriteHeader(401)
		return
	}
	g.UploadTries++
	if len(g.UploadStatus) > 0 {
		st := g.UploadStatus[0]
		g.UploadStatus = g.UploadStatus[1:]
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(st)
		return
	}
	if r.Header.Get("X-P2P-Grant") != g.Grant || r.ContentLength < 0 {
		w.WriteHeader(403)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
	sum := sha256.Sum256(data)
	if err != nil || int64(len(data)) != r.ContentLength || hex.EncodeToString(sum[:]) != r.Header.Get("X-Content-SHA256") {
		w.WriteHeader(409)
		return
	}
	p, err := url.PathUnescape(r.Header.Get("X-P2P-Path"))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	if g.Uploads == nil {
		g.Uploads, g.UploadPaths = map[string][]byte{}, map[string]string{}
	}
	idSum := sha256.Sum256(append([]byte(p+"\x00"), data...))
	id := hex.EncodeToString(idSum[:16])
	g.Uploads[id], g.UploadPaths[id] = data, p
	writeJSON(w, map[string]any{"file_id": id})
}

type EnvOpts struct {
	Issued, Expires int64
	Key             ed25519.PrivateKey
	GatewayID       string
}

func (g *MockGateway) Envelope(cmd map[string]any, o EnvOpts) Envelope {
	now := time.Now().Unix()
	if o.Issued == 0 {
		o.Issued = now
	}
	if o.Expires == 0 {
		o.Expires = o.Issued + 60
	}
	if o.Key == nil {
		o.Key = g.Priv
	}
	if o.GatewayID == "" {
		o.GatewayID = g.ID
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	payload, _ := json.Marshal(cmd)
	sig := ed25519.Sign(o.Key, EnvelopeBytes(o.GatewayID, o.Issued, o.Expires, nonce, payload))
	id, _ := cmd["command_id"].(string)
	return Envelope{PayloadB64: base64.StdEncoding.EncodeToString(payload), SignatureHex: hex.EncodeToString(sig), GatewayID: o.GatewayID,
		IssuedAtUnix: o.Issued, ExpiresAtUnix: o.Expires, NonceHex: hex.EncodeToString(nonce), CommandID: id}
}

func (g *MockGateway) Send(cmd map[string]any, o EnvOpts) {
	e := g.Envelope(cmd, o)
	g.mu.Lock()
	g.Queue = append(g.Queue, e)
	g.mu.Unlock()
}

func (g *MockGateway) Result(id string) map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.Results[id]
}
func (g *MockGateway) EventsFor(id string) []map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]any{}, g.Events[id]...)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timeout waiting for condition")
}

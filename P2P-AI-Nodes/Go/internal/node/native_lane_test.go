package node

// native_lane_test.go — NR-8: the native NEXUS lane. A fake `nexus-runtime serve --profile p2p-ai` answers the
// handshake (service "nexus-runtime"), /api/tags (NEXUS containers with their own digests) and Ollama-format NDJSON
// on /api/chat and /api/generate. The tests check: only parity-confirmed containers are served, as `nexus/` names;
// a `nexus/` name reaches only the runtime (prefix stripped, never Ollama); Ollama models named `nexus/...` are
// hidden; the proxy and the runtime are never confused; a broken runtime takes the lane down; the token never leaks.

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	rtDigestA = strings.Repeat("1", 64) // passed container
	rtDigestB = strings.Repeat("2", 64) // same name, other build: not on the list
)

type fakeRuntime struct {
	*httptest.Server
	mu        sync.Mutex
	handshake map[string]any
	tags      []any
	status    int
	paths     []string
	models    []string // model field of each inference body
	badAuth   int
	// ADR-038 E10 (nexus_swarm_test.go): the runtime's swarm record and the bodies its grant routes saw.
	swarm      map[string]any
	swarmCalls []map[string]any
	grantCode  int
}

func newFakeRuntime(t *testing.T) *fakeRuntime {
	f := &fakeRuntime{
		handshake: map[string]any{"profile": "p2p-ai", "profile_version": 1, "engine_version": "0.2.0",
			"service": "nexus-runtime", "features": []any{"stateless", "ollama-routes", "under_score"}},
		tags: []any{
			map[string]any{"name": "qwen-t", "model": "qwen-t", "size": 1234, "digest": rtDigestA},
			map[string]any{"name": "other", "digest": rtDigestB},                     // not on the list
			map[string]any{"name": "no-digest", "digest": ""},                        // unpinned
			map[string]any{"name": "bad/name", "digest": rtDigestA},                  // slash refused
			map[string]any{"name": "evil\nname", "digest": rtDigestA},                // control character refused
			map[string]any{"name": "qwen-t", "model": "qwen-t", "digest": rtDigestA}, // duplicate
		}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+testNexusToken {
			f.badAuth++
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case nexusHandshakePath:
			writeJSON(w, f.handshake)
		case "/api/tags":
			writeJSON(w, map[string]any{"models": f.tags})
		case "/api/chat", "/api/generate":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.paths = append(f.paths, r.URL.Path)
			f.models = append(f.models, str(b, "model"))
			if _, has := b["nexus_inject"]; has {
				f.models = append(f.models, "INJECT-LEAKED")
			}
			if f.status != 0 {
				w.WriteHeader(f.status)
				return
			}
			w.Header().Set("X-Nexus-Original-Tokens", "10")
			w.Header().Set("X-Nexus-Packed-Tokens", "6")
			w.Header().Set("X-Nexus-Tokens-Saved", "4")
			done := map[string]any{"done": true, "eval_count": 1, nexusTokensKey: "forged"}
			if r.URL.Path == "/api/chat" {
				writeND(w, map[string]any{"message": map[string]any{"role": "assistant", "content": "from-runtime"}, "done": false}, done)
			} else {
				writeND(w, map[string]any{"response": "from-runtime", "done": false}, done)
			}
		case "/v1/embeddings":
			// ADR-038 E9b: the runtime's OpenAI embeddings route; answers in reverse order to check index handling.
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.paths = append(f.paths, r.URL.Path)
			f.models = append(f.models, str(b, "model"))
			if f.status != 0 {
				w.WriteHeader(f.status)
				return
			}
			in, _ := b["input"].([]any)
			data := []any{}
			for i := len(in) - 1; i >= 0; i-- {
				data = append(data, map[string]any{"index": i, "embedding": []float64{float64(i + 1), 0.5, -0.25}})
			}
			writeJSON(w, map[string]any{"object": "list", "data": data, "usage": map[string]any{"prompt_tokens": 7}})
		case "/nexus/p2p/swarm":
			if f.swarm == nil {
				writeJSON(w, map[string]any{"ok": true, "running": false})
				return
			}
			writeJSON(w, f.swarm)
		case "/nexus/p2p/swarm/grant", "/nexus/p2p/swarm/revoke", "/nexus/p2p/swarm/generate":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			b["_path"] = r.URL.Path
			f.swarmCalls = append(f.swarmCalls, b)
			if f.grantCode != 0 {
				w.WriteHeader(f.grantCode)
				return
			}
			switch r.URL.Path {
			case "/nexus/p2p/swarm/grant":
				writeJSON(w, map[string]any{"ok": true, "grant_id": strings.Repeat("ab", 16), "kind": "inference"})
			case "/nexus/p2p/swarm/revoke":
				writeJSON(w, map[string]any{"ok": true, "revoked": true})
			default:
				writeJSON(w, map[string]any{"ok": true, "text": "from-swarm", "finish_reason": "stop", "token_ids": []any{1, 2, 3}})
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeRuntime) set(fn func(f *fakeRuntime)) { f.mu.Lock(); fn(f); f.mu.Unlock() }
func (f *fakeRuntime) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.models...)
}

// nativeParity is a pass list confirming runtime container qwen-t@rtDigestA on runtime 0.2.0.
func nativeParity(t *testing.T) *ParityList {
	t.Helper()
	l, err := ParseParityList(parityDoc(parityEntryJSON(func(m map[string]any) {
		m["engine_version"], m["runtime_model"], m["runtime_digest"] = "0.2.0", "qwen-t", rtDigestA
	})))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func attachRuntime(t *testing.T, o *Ollama, f *fakeRuntime, parity *ParityList, allowed []string) *nativeLane {
	t.Helper()
	l, err := newNativeLane(f.URL, TLSConfig{}, false, testNexusToken, NexusLimits{}, parity, allowed)
	if err != nil {
		t.Fatal(err)
	}
	o.SetNative(l)
	return l
}

func TestNativeLaneServesOnlyParityConfirmedContainers(t *testing.T) {
	o, _, _ := ollamaWithNexus(t, false)
	f := newFakeRuntime(t)
	l := attachRuntime(t, o, f, nativeParity(t), nil)
	if o.NativeModels() != nil || o.NativeInfo() != nil {
		t.Fatal("nothing before the handshake")
	}
	l.x.handshake()
	got := o.NativeModels()
	if len(got) != 1 || got[0].Name != "nexus/qwen-t" || got[0].Digest != rtDigestA || got[0].Size != 1234 {
		t.Fatalf("native models %#v", got)
	}
	// Another runtime build: the pass does not carry over (X1, SI-7).
	f.set(func(f *fakeRuntime) { f.handshake["engine_version"] = "0.2.1" })
	l.x.handshake()
	if len(o.NativeModels()) != 0 {
		t.Fatal("a pass carried over to another runtime build")
	}
	// No list at all: nothing is served.
	f.set(func(f *fakeRuntime) { f.handshake["engine_version"] = "0.2.0" })
	o2, _, _ := ollamaWithNexus(t, false)
	l2 := attachRuntime(t, o2, f, nil, nil)
	l2.x.handshake()
	if o2.NativeInfo() == nil || len(o2.NativeModels()) != 0 {
		t.Fatal("without a pass list the lane must be up but serve nothing")
	}
	// allowed_models set without the exact nexus/ name: nothing; with it: served.
	o3, _, _ := ollamaWithNexus(t, false)
	l3 := attachRuntime(t, o3, f, nativeParity(t), []string{"llama3.2:1b"})
	l3.x.handshake()
	if len(o3.NativeModels()) != 0 {
		t.Fatal("allowed_models must list the nexus/ name")
	}
	l3.allowed = []string{"nexus/qwen-t"}
	l3.x.handshake()
	if len(o3.NativeModels()) != 1 {
		t.Fatal("listed nexus/ name not served")
	}
}

func TestNativeLaneRefusesAProxyAndTheProxyRefusesTheRuntime(t *testing.T) {
	o, _, nx := ollamaWithNexus(t, false)
	// The proxy's handshake says nexus-proxy: as the runtime it is refused.
	l, err := newNativeLane(nx.URL, TLSConfig{}, false, testNexusToken, NexusLimits{}, nativeParity(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	o.SetNative(l)
	l.x.handshake()
	if o.NativeInfo() != nil {
		t.Fatal("a nexus-proxy handshake was accepted as the runtime")
	}
	// The runtime's handshake as the proxy is refused too.
	f := newFakeRuntime(t)
	x, err := newNexusBackend(f.URL, TLSConfig{}, false, testNexusToken, false, NexusLimits{})
	if err != nil {
		t.Fatal(err)
	}
	o.SetNexus(x)
	x.handshake()
	if o.NexusInfo() != nil || o.Engine() != ModelEngineOllama {
		t.Fatal("a nexus-runtime handshake was accepted as the proxy")
	}
}

func TestNativeNamesGoOnlyToTheRuntime(t *testing.T) {
	o, m, nx := ollamaWithNexus(t, false)
	nx.handshakeOK(t, o)
	f := newFakeRuntime(t)
	l := attachRuntime(t, o, f, nativeParity(t), nil)
	l.x.handshake()
	var text strings.Builder
	var final map[string]any
	err := o.Stream("nexus/qwen-t", map[string]any{"prompt": "hi", "nexus_inject": true}, 16, func(ch map[string]any) bool {
		text.WriteString(str(ch, "response"))
		if d, _ := ch["done"].(bool); d {
			final = ch
		}
		return true
	})
	if err != nil || text.String() != "from-runtime" {
		t.Fatalf("native stream: %q %v", text.String(), err)
	}
	if c := f.calls(); len(c) != 1 || c[0] != "qwen-t" {
		t.Fatalf("runtime saw %v (prefix must be stripped, no inject flag)", c)
	}
	if tel, ok := final[nexusTokensKey].(map[string]any); !ok || tel["saved"] != int64(4) {
		t.Fatalf("nexus_tokens = %#v (must come from the headers, never the body)", final[nexusTokensKey])
	}
	if ollamaGenerates(m) != 0 || nx.served() != 0 {
		t.Fatal("a native name reached Ollama or the proxy")
	}
	// An Ollama name never reaches the runtime.
	if _, err := collect(t, o, map[string]any{"prompt": "x"}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls()) != 1 {
		t.Fatal("an Ollama name reached the runtime")
	}
	// The runtime serves no embed route: a native name is refused, never sent to Ollama.
	if _, err := o.inferDo(t.Context(), "/api/embed", map[string]any{"model": "nexus/qwen-t"}); err != errNativeUnavailable {
		t.Fatalf("native embed: %v", err)
	}
}

// handshakeOK brings the fake proxy into use.
func (f *fakeNexus) handshakeOK(t *testing.T, o *Ollama) {
	t.Helper()
	o.nx.handshake()
	if o.Engine() != ModelEngineNexusProxy {
		t.Fatal("proxy not in use")
	}
}

func TestNativeFailureTakesTheLaneDownWithoutFallback(t *testing.T) {
	o, m, _ := ollamaWithNexus(t, false)
	f := newFakeRuntime(t)
	l := attachRuntime(t, o, f, nativeParity(t), nil)
	l.x.handshake()
	f.set(func(f *fakeRuntime) { f.status = 500 })
	if err := o.Stream("nexus/qwen-t", map[string]any{"prompt": "x"}, 16, func(map[string]any) bool { return true }); err == nil {
		t.Fatal("a failing runtime must fail the call")
	}
	if ollamaGenerates(m) != 0 {
		t.Fatal("native failure fell back to Ollama")
	}
	if o.NativeInfo() != nil || o.NativeModels() != nil {
		t.Fatal("a 500 must take the lane down")
	}
	if err := o.Stream("nexus/qwen-t", map[string]any{"prompt": "x"}, 16, func(map[string]any) bool { return true }); err != errNativeUnavailable {
		t.Fatalf("while down: %v", err)
	}
	// Back after the next good handshake.
	f.set(func(f *fakeRuntime) { f.status = 0 })
	l.x.handshake()
	if len(o.NativeModels()) != 1 {
		t.Fatal("lane did not come back")
	}
	// Over the profile token cap: refused locally, never sent.
	before := len(f.calls())
	if err := o.Stream("nexus/qwen-t", map[string]any{"prompt": "x"}, NexusDefaultMaxTokens+1, func(map[string]any) bool { return true }); err != errNexusTokens {
		t.Fatalf("over the cap: %v", err)
	}
	if len(f.calls()) != before {
		t.Fatal("an over-cap call reached the runtime")
	}
}

func TestNativeLicencePoolNeedsTheRuntimeFeature(t *testing.T) {
	o, _, _ := ollamaWithNexus(t, false)
	f := newFakeRuntime(t)
	l := attachRuntime(t, o, f, nativeParity(t), nil)
	l.x.handshake()
	err := o.Stream("nexus/qwen-t", map[string]any{"prompt": "x", "licence_pool": map[string]any{"exclude": []string{"nc-expert"}}}, 16,
		func(map[string]any) bool { return true })
	if err != errLicencePool || len(f.calls()) != 0 {
		t.Fatalf("a licence pool reached a runtime without licence_pool_v1: %v %v", err, f.calls())
	}
	// A forced proxy that lists the feature does not make the runtime ready.
	o.nx.forced = true
	o.nx.info.Store(&NexusInfo{ProfileVersion: 1, EngineVersion: "0.1.0", Features: []string{licencePoolFeature}})
	if !o.LicencePoolReady() {
		t.Fatal("proxy not ready")
	}
	err = o.Stream("nexus/qwen-t", map[string]any{"prompt": "x", "licence_pool": map[string]any{"exclude": []string{"nc-expert"}}}, 16,
		func(map[string]any) bool { return true })
	if err != errLicencePool || len(f.calls()) != 0 {
		t.Fatalf("the proxy's feature was taken for the runtime's: %v", err)
	}
	// The runtime lists it: the pool goes to the runtime.
	f.set(func(f *fakeRuntime) { f.handshake["features"] = []any{"stateless", licencePoolFeature} })
	l.x.handshake()
	err = o.Stream("nexus/qwen-t", map[string]any{"prompt": "x", "licence_pool": map[string]any{"exclude": []string{"nc-expert"}}}, 16,
		func(map[string]any) bool { return true })
	if err != nil || len(f.calls()) != 1 {
		t.Fatalf("runtime with the feature: %v %v", err, f.calls())
	}
}

func TestOllamaModelsNamedNexusAreHidden(t *testing.T) {
	_, ol, n := setup(t)
	fake := "nexus/qwen-t"
	ol.mu.Lock()
	ol.Installed[fake] = strings.Repeat("9", 64)
	ol.mu.Unlock()
	ol.setLoaded(fake)
	n.Cfg.AllowedModels = []string{"llama3.2:1b", fake}
	caps := n.Capabilities()
	if strings.Contains(toJSON(caps["models"]), fake) || strings.Contains(toJSON(caps["loaded"]), fake) {
		t.Fatalf("an Ollama model in the native namespace was advertised: %v %v", caps["models"], caps["loaded"])
	}
	pol, _ := n.policy(nil)
	if contains(pol.AllowedDigests, strings.Repeat("9", 64)) {
		t.Fatal("an Ollama model in the native namespace was allowed")
	}
}

func TestNodeAdvertisesAndRunsTheNativeLane(t *testing.T) {
	gw, _, n := setup(t)
	f := newFakeRuntime(t)
	n.parity = nativeParity(t)
	attachRuntime(t, n.Ol, f, n.parity, nil)
	n.handshakeNexusNow()
	caps := n.Capabilities()
	if !strings.Contains(toJSON(caps["models"]), `"nexus/qwen-t"`) || !strings.Contains(toJSON(caps["loaded"]), rtDigestA) {
		t.Fatalf("native model not advertised: %v %v", caps["models"], caps["loaded"])
	}
	lanes := toJSON(caps["engines"])
	if !strings.Contains(lanes, `"kind":"nexus-native"`) || strings.Contains(lanes, "under_score") {
		t.Fatalf("engines = %s", lanes)
	}
	rec, _ := caps["nexus_native"].(map[string]any)
	if rec["engine_version"] != "0.2.0" {
		t.Fatalf("nexus_native = %#v", rec)
	}
	if strings.Contains(toJSON(caps), testNexusToken) {
		t.Fatal("capabilities carry the runtime token")
	}
	if !strings.Contains(toJSON(n.workerStatus()["loaded"]), rtDigestA) {
		t.Fatal("status loaded misses the native model")
	}
	cycle(t, n)
	gw.Send(cmd("nr1", "run_inference", map[string]any{"job_id": "jn1", "model_digest": rtDigestA, "prompt": "hello"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return completed(gw.EventsFor("jn1")) })
	ev := gw.EventsFor("jn1")
	if last := ev[len(ev)-1]; last["type"] != "completed" || !strings.Contains(toJSON(ev), "from-runtime") {
		t.Fatalf("native job events %v", ev)
	}
	// Native models are not loaded through Ollama.
	gw.Send(cmd("nl1", "load_model", map[string]any{"model": map[string]any{"name": "nexus/qwen-t", "digest": rtDigestA}}), EnvOpts{})
	// ADR-038 E9b: a native model embeds through the runtime's /v1/embeddings, prefix stripped, vectors in input order.
	gw.Send(cmd("ne1", "embed", map[string]any{"request_id": "em_e1", "model_digest": rtDigestA, "input": []any{"x", "y"}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("nl1") != nil && gw.Result("ne1") != nil })
	if gw.Result("nl1")["ok"] != false || gw.Result("ne1")["ok"] != true {
		t.Fatalf("load %v embed %v", gw.Result("nl1"), gw.Result("ne1"))
	}
	em := sub(gw.Result("ne1"), "embed")
	vecs, _ := em["vectors_b64"].([]any)
	if num(em, "dims") != 3 || len(vecs) != 2 || num(em, "prompt_eval_count") != 7 {
		t.Fatalf("embed result %v", em)
	}
	first, _ := base64.StdEncoding.DecodeString(vecs[0].(string))
	if math.Float32frombits(binary.LittleEndian.Uint32(first)) != 1 {
		t.Fatal("vectors not in input order")
	}
	if c := f.calls(); c[len(c)-1] != "qwen-t" {
		t.Fatalf("runtime saw model %v", c)
	}
	// An unknown digest is still refused.
	gw.Send(cmd("ne2", "embed", map[string]any{"request_id": "em_e2", "model_digest": rtDigestB, "input": []any{"x"}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("ne2") != nil })
	if gw.Result("ne2")["ok"] != false {
		t.Fatalf("embed of an unconfirmed container: %v", gw.Result("ne2"))
	}
}

func TestDecodeNativeEmbeddings(t *testing.T) {
	ok := `{"data":[{"index":1,"embedding":[2]},{"index":0,"embedding":[1]}],"usage":{"prompt_tokens":3}}`
	v, pt, err := decodeNativeEmbeddings([]byte(ok), 2)
	if err != nil || pt != 3 || v[0][0] != 1 || v[1][0] != 2 {
		t.Fatalf("%v %d %v", v, pt, err)
	}
	for name, bad := range map[string]string{
		"count":     `{"data":[{"index":0,"embedding":[1]}]}`,
		"duplicate": `{"data":[{"index":0,"embedding":[1]},{"index":0,"embedding":[2]}]}`,
		"range":     `{"data":[{"index":0,"embedding":[1]},{"index":5,"embedding":[2]}]}`,
		"no index":  `{"data":[{"embedding":[1]},{"index":1,"embedding":[2]}]}`,
		"empty":     `{"data":[{"index":0,"embedding":[]},{"index":1,"embedding":[2]}]}`,
		"not json":  `<html>`,
	} {
		if _, _, err := decodeNativeEmbeddings([]byte(bad), 2); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, pt, _ := decodeNativeEmbeddings([]byte(`{"data":[{"index":0,"embedding":[1]}],"usage":{"prompt_tokens":1e12}}`), 1); pt != 0 {
		t.Fatalf("absurd token count kept: %d", pt)
	}
}

func TestValidateNativeLane(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "rt.token")
	if err := os.WriteFile(tok, []byte(testNexusToken), 0o600); err != nil {
		t.Fatal(err)
	}
	base := func() Config {
		c := Defaults()
		c.NexusRuntimeURL, c.NexusRuntimeTokenFile = "http://127.0.0.1:11436", tok
		return c
	}
	if err := validateNativeLane(base()); err != nil {
		t.Fatalf("valid lane refused: %v", err)
	}
	for name, mut := range map[string]func(c *Config){
		"no token":       func(c *Config) { c.NexusRuntimeTokenFile = "" },
		"token, no url":  func(c *Config) { c.NexusRuntimeURL = "" },
		"not http":       func(c *Config) { c.NexusRuntimeURL = "ftp://127.0.0.1:1" },
		"metadata host":  func(c *Config) { c.NexusRuntimeURL = "http://169.254.169.254" },
		"remote host":    func(c *Config) { c.NexusRuntimeURL = "https://8.8.8.8:11436" },
		"userinfo":       func(c *Config) { c.NexusRuntimeURL = "http://u:p@127.0.0.1:11436" },
		"same as proxy":  func(c *Config) { c.NexusRuntimeURL = c.NexusURL },
		"limits too big": func(c *Config) { c.NexusMaxTokens = nexusMaxTokensCap + 1 },
	} {
		c := base()
		mut(&c)
		if validateNativeLane(c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if validateNativeLane(Defaults()) != nil {
		t.Fatal("no lane must be valid")
	}
}

func TestParityNativePinParsing(t *testing.T) {
	ok := parityEntryJSON(func(m map[string]any) { m["runtime_model"], m["runtime_digest"] = "qwen-t", rtDigestA })
	if _, err := ParseParityList(parityDoc(ok)); err != nil {
		t.Fatalf("native entry refused: %v", err)
	}
	for name, mut := range map[string]func(m map[string]any){
		"model only":     func(m map[string]any) { m["runtime_model"] = "qwen-t" },
		"digest only":    func(m map[string]any) { m["runtime_digest"] = rtDigestA },
		"bad digest":     func(m map[string]any) { m["runtime_model"], m["runtime_digest"] = "qwen-t", "ABC" },
		"slash in model": func(m map[string]any) { m["runtime_model"], m["runtime_digest"] = "a/b", rtDigestA },
		"number":         func(m map[string]any) { m["runtime_model"], m["runtime_digest"] = 1, rtDigestA },
	} {
		if _, err := ParseParityList(parityDoc(parityEntryJSON(mut))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The same Ollama pass can pin two containers (two conversion policies); a repeat of both is refused.
	two := parityEntryJSON(func(m map[string]any) { m["runtime_model"], m["runtime_digest"] = "qwen-t", rtDigestB })
	if _, err := ParseParityList(parityDoc(ok, two)); err != nil {
		t.Fatalf("two containers refused: %v", err)
	}
	if _, err := ParseParityList(parityDoc(ok, ok)); err == nil {
		t.Fatal("duplicate accepted")
	}
	// An entry without the pin never matches natively.
	l, _ := ParseParityList(parityDoc(parityEntryJSON(nil)))
	if l.MatchNative("llama3.2:1b", d1, "0.1.0", time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("an Ollama-only pass matched natively")
	}
}

// TestNativeLiveRuntime runs against a real `nexus-runtime serve --profile p2p-ai` (skipped unless
// P2P_NEXUS_RUNTIME_LIVE_URL and P2P_NEXUS_RUNTIME_LIVE_TOKEN_FILE are set). It builds a one-entry pass list for the
// runtime's own model P2P_NEXUS_RUNTIME_LIVE_MODEL (container digest and engine version read from the runtime), then
// checks the handshake, the nexus/ listing, generate and chat through the node's native path, and that a container
// digest the list does not pin is not served.
func TestNativeLiveRuntime(t *testing.T) {
	base, tokFile := os.Getenv("P2P_NEXUS_RUNTIME_LIVE_URL"), os.Getenv("P2P_NEXUS_RUNTIME_LIVE_TOKEN_FILE")
	if base == "" || tokFile == "" {
		t.Skip("set P2P_NEXUS_RUNTIME_LIVE_URL and P2P_NEXUS_RUNTIME_LIVE_TOKEN_FILE to run against a real nexus-runtime")
	}
	model := os.Getenv("P2P_NEXUS_RUNTIME_LIVE_MODEL")
	if model == "" {
		model = "qwen-t"
	}
	tok, err := ReadNexusToken(tokFile)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMockOllama(map[string]string{})
	t.Cleanup(m.Close)
	o, err := NewOllamaWithPolicy(m.URL, TLSConfig{}, false)
	if err != nil {
		t.Fatal(err)
	}
	// First pass with no list: the lane must come up but serve nothing (X1).
	l, err := newNativeLane(base, TLSConfig{}, false, tok, NexusLimits{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	o.SetNative(l)
	l.x.handshake()
	info := o.NativeInfo()
	if info == nil {
		t.Fatal("the real runtime did not pass the handshake")
	}
	if len(o.NativeModels()) != 0 {
		t.Fatal("served without a pass list")
	}
	tags, err := l.x.c.JSONCtx(t.Context(), "GET", "/api/tags", nil, l.x.auth)
	if err != nil {
		t.Fatal(err)
	}
	digest := ""
	for _, e := range asList(tags["models"]) {
		if firstStr(e, "name", "model") == model {
			digest = str(e, "digest")
		}
	}
	if !hex64.MatchString(digest) {
		t.Fatalf("runtime lists %s without a 64-hex digest (%q)", model, digest)
	}
	t.Logf("runtime engine %s, features %v, %s digest %s", info.EngineVersion, info.Features, model, digest)
	l.parity, err = ParseParityList(parityDoc(parityEntryJSON(func(e map[string]any) {
		e["engine_version"], e["runtime_model"], e["runtime_digest"] = info.EngineVersion, model, digest
		e["passed"], e["expires"] = time.Now().UTC().Format("2006-01-02"), time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	})))
	if err != nil {
		t.Fatal(err)
	}
	l.x.handshake()
	got := o.NativeModels()
	if len(got) != 1 || got[0].Name != NativePrefix+model || got[0].Digest != digest {
		t.Fatalf("native models %#v", got)
	}
	for name, cmd := range map[string]map[string]any{
		"generate": {"prompt": "Say hi."},
		"chat":     {"messages": []any{map[string]any{"role": "user", "content": "Say hi."}}},
	} {
		var b strings.Builder
		chunks, done := 0, false
		err := o.Stream(NativePrefix+model, cmd, 16, func(ch map[string]any) bool {
			chunks++
			b.WriteString(str(ch, "response"))
			b.WriteString(str(sub(ch, "message"), "content"))
			if d, _ := ch["done"].(bool); d {
				done = true
			}
			return true
		})
		if err != nil || chunks == 0 || !done {
			t.Fatalf("%s: err %v, %d chunks, done %v", name, err, chunks, done)
		}
		t.Logf("%s: %d chunks, answer %q", name, chunks, b.String())
	}
	// ADR-038 E9b: embeddings from the real runtime (/v1/embeddings), two inputs, equal finite dimensions.
	vecs, pt, err := o.nativeEmbed(t.Context(), NativePrefix+model, []string{"hello world", "the door is violet"}, 0)
	if err != nil {
		t.Fatalf("native embed: %v", err)
	}
	dims, valid := checkVectors(vecs, 2)
	if !valid {
		t.Fatalf("native embed returned invalid vectors (%d)", len(vecs))
	}
	t.Logf("embed: 2 vectors of %d dims, %d prompt tokens", dims, pt)
	if ollamaGenerates(m) != 0 {
		t.Fatal("a native call reached Ollama")
	}
	// A list that pins another container digest: nothing served.
	l.parity, _ = ParseParityList(parityDoc(parityEntryJSON(func(e map[string]any) {
		e["engine_version"], e["runtime_model"], e["runtime_digest"] = info.EngineVersion, model, strings.Repeat("0", 64)
		e["passed"], e["expires"] = time.Now().UTC().Format("2006-01-02"), time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	})))
	l.x.handshake()
	if len(o.NativeModels()) != 0 {
		t.Fatal("served a container the list does not pin")
	}
}

// TestNativeWireReportsContainerSizeAsVRAM covers NR-8: the capabilities `loaded` list carries the container's
// byte size as vram_bytes so the gateway sizes the resident from real weights, not its flat 4 GB fallback for a
// `nexus/` name with no parseable parameter count. An unknown size (0) still reports 0 so the gateway estimates.
func TestNativeWireReportsContainerSizeAsVRAM(t *testing.T) {
	const want = int64(1_900_000_000) // a 1.9 GB container (the PC case sized at 4 GB before)
	wire := nativeWire([]NativeModel{
		{Name: "nexus/qwen-t", Digest: strings.Repeat("a", 64), Size: want},
		{Name: "nexus/no-size", Digest: strings.Repeat("b", 64), Size: 0},
	})
	if len(wire) != 2 {
		t.Fatalf("want 2 wire entries, got %d", len(wire))
	}
	if got := wire[0]["vram_bytes"]; got != want {
		t.Fatalf("vram_bytes = %v (%T), want %d: the real container size must be reported", got, got, want)
	}
	if got := wire[1]["vram_bytes"]; got != int64(0) {
		t.Fatalf("vram_bytes = %v, want 0 when the size is unknown (gateway estimates)", got)
	}
}

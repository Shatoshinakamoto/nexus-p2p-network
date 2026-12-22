package gateway

// fuzz_inputs_test.go -- native Go fuzz tests (go test -fuzz) for the gateway's untrusted JSON inputs:
// client chat requests (OpenAI and Ollama formats), admin plan-signing requests, every message a node sends on
// the node port, node job results (gzip + base64), and node records read back from the shared Redis registry.
//
// Purpose: each decoder sees bytes from a client, a node or Redis before any other check. The fuzz tests feed
//   arbitrary input and check the decoder's promises, not only "no panic":
//   * chat parsing: a refusal is a 400 with a fixed printable message; an accepted request has a model name of
//     1-200 bytes, messages that pass ValidateMessages, tools that pass ValidateTools, only allow-listed
//     options, and no empty or duplicate attachment ids;
//   * plan requests: a plan the gateway signs passes its own validation, verifies with the plan key, fits the
//     C++ Open-frame bound, and decodes with an independent reference decoder of P2PGPU-PLAN-V1 to the same
//     fields (so the Go encoder and the C++ decoder agree on every plan the gateway can emit);
//   * node port: no request makes the handler panic or answer 500 (ServeHTTP turns a panic into a 500), every
//     answer is a JSON object, and the fuzzing node's session stays valid (no input can hijack or end it);
//   * node results: decodeResult never returns more than maxResultBytes (gzip bombs, CWE-409), and when the
//     node sent a digest, the result matches it (CWE-345);
//   * Redis records: an accepted node passes the SSRF endpoint check again (CWE-918) and has bounded fields.
// Run: go test ./internal/gateway -run '^Fuzz' (seed corpus only, part of the normal test run), or
//   go test ./internal/gateway -run '^$' -fuzz '^FuzzParseChatRequest$' -fuzztime 60s (one target at a time).
// Inputs / trust boundary: the fuzz input stands for attacker-controlled request bodies and Redis contents.
//   The node identity key is derived from a fixed public seed so the corpus stays valid between runs; it is a
//   TEST-ONLY key and never used outside this file.
// Security: CWE-20, CWE-209, CWE-345, CWE-347, CWE-400, CWE-409, CWE-770, CWE-918. NIST SSDF PW.8,
//   SP 800-53 SA-11(8), SI-10.
// Dependencies: Go standard library only (testing fuzzing, net/http/httptest, crypto/ed25519).

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// printableASCII reports whether s is non-empty printable ASCII (what an error message returned to a client
// or written to a log may contain; CWE-117, CWE-209).
func printableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ---- Client chat requests -------------------------------------------------------------------------------

// ollamaOptionKeys is the allow-list parseOllama copies from "options". openAIOptionKeys is what
// parseOpenAI may set: temperature, top_p, seed, stop, and max_tokens as num_predict.
var ollamaOptionKeys = map[string]bool{"temperature": true, "num_predict": true, "top_p": true, "top_k": true,
	"seed": true, "stop": true, "num_ctx": true}
var openAIOptionKeys = map[string]bool{"temperature": true, "num_predict": true, "top_p": true, "seed": true,
	"stop": true}

// fuzzOutputCap is the GATEWAY_MAX_OUTPUT_TOKENS value the fuzz test applies with capOutput.
const fuzzOutputCap = 4096

// checkAcceptedOptions re-states the option ranges of options.go (temperature 0..2, top_p 0..1, top_k
// integer 0..1000, |seed| <= 2^53, num_ctx integer 1..131072, num_predict integer >= 1 or Ollama's -1/-2,
// stop: up to 16 strings of at most 200 bytes, 4 for OpenAI) independently of checkOptions, so a parser
// path that skips the check, or a check that drifts, fails here. Then it applies capOutput and requires a
// bounded num_predict, which is the guarantee the node relies on.
//
// Security: CWE-20 (allow-listed keys, types and ranges) and CWE-770 (output length always bounded).
func checkAcceptedOptions(t *testing.T, api string, opts Map) {
	t.Helper()
	intIn := func(v any, lo, hi float64) bool {
		f, ok := v.(float64)
		return ok && f == math.Trunc(f) && f >= lo && f <= hi
	}
	numIn := func(v any, lo, hi float64) bool {
		f, ok := v.(float64)
		return ok && !math.IsNaN(f) && f >= lo && f <= hi
	}
	for k, v := range opts {
		// SECURITY: a client can set only allow-listed generation options on the node (CWE-20).
		if !ollamaOptionKeys[k] || (api == "openai" && !openAIOptionKeys[k]) {
			t.Fatalf("option %q passed through for %s", k, api)
		}
		ok := true
		switch k {
		case "temperature":
			ok = numIn(v, 0, 2)
		case "top_p":
			ok = numIn(v, 0, 1)
		case "top_k":
			ok = intIn(v, 0, 1000)
		case "seed":
			ok = intIn(v, -(1 << 53), 1<<53)
		case "num_ctx":
			ok = intIn(v, 1, 131072)
		case "num_predict":
			f, isNum := v.(float64)
			ok = isNum && f == math.Trunc(f) && !math.IsInf(f, 0) && (f >= 1 || (api != "openai" && (f == -1 || f == -2)))
		case "stop":
			l, isList := v.([]string)
			max := 16
			if api == "openai" {
				max = 4
			}
			ok = isList && len(l) <= max
			for _, x := range l {
				ok = ok && len(x) <= 200
			}
		}
		if !ok {
			t.Fatalf("%s accepted option %s = %#v outside its range", api, k, v)
		}
	}
	// SECURITY: whatever the client asked for, the node gets a bounded output length (CWE-770).
	capped := Map{}
	for k, v := range opts {
		capped[k] = v
	}
	capOutput(capped, fuzzOutputCap)
	if f, isNum := capped["num_predict"].(float64); !isNum || f < 1 || f > fuzzOutputCap || f != math.Trunc(f) {
		t.Fatalf("num_predict after the cap is %#v (asked %#v)", capped["num_predict"], opts["num_predict"])
	}
}

func FuzzParseChatRequest(f *testing.F) {
	for _, s := range []string{
		`{"model":"llama3.2:1b","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"file","file_id":"f1"}]}],"attachments":["f2","f1"],"stream":true,"stream_options":{"include_usage":true}}`,
		`{"model":"m","messages":[{"role":"assistant","content":"","tool_calls":[{"id":"c1","function":{"name":"get","arguments":"{\"a\":1}"}}]},{"role":"tool","tool_call_id":"c1","content":"r"}],"tools":[{"type":"function","function":{"name":"get","parameters":{"type":"object"}}}]}`,
		`{"model":"m","prompt":"p","system":"s","options":{"temperature":0.1,"num_predict":5,"stop":["x"]}}`,
		`{"model":"m","messages":[{"role":"system","content":"s"},{"role":"user","content":"u"}],"max_tokens":16,"temperature":0.5,"top_p":0.9,"workspace_id":"w","session_id":"s"}`,
		// Edges of the option ranges (options.go): accepted, then capped.
		`{"model":"m","prompt":"p","options":{"num_predict":-1,"num_ctx":131072,"top_k":1000,"seed":-9007199254740992,"stop":"x","temperature":2,"top_p":0}}`,
		`{"model":"m","messages":[{"role":"user","content":"u"}],"max_tokens":1e15,"seed":3,"stop":["a","b","c","d"]}`,
		// Just outside them, one value per body so each bound is tested on its own: refused with 400.
		`{"model":"m","prompt":"p","options":{"num_predict":0}}`,
		`{"model":"m","prompt":"p","options":{"num_ctx":131073}}`,
		`{"model":"m","prompt":"p","options":{"top_k":1001}}`,
		`{"model":"m","prompt":"p","options":{"temperature":2.01}}`,
		`{"model":"m","prompt":"p","options":{"top_p":1.01}}`,
		`{"model":"m","prompt":"p","options":{"seed":9007199254740994}}`,
		`{"model":"m","prompt":"p","options":{"stop":["x","x","x","x","x","x","x","x","x","x","x","x","x","x","x","x","x"]}}`,
		`{"model":"m","messages":[{"role":"user","content":"u"}],"max_tokens":-1}`,
		`{"model":"m","messages":[{"role":"user","content":"u"}],"stop":["a","b","c","d","e"]}`,
	} {
		for mode := uint8(0); mode < 3; mode++ {
			f.Add(mode, []byte(s))
		}
	}
	f.Fuzz(func(t *testing.T, mode uint8, body []byte) {
		if len(body) > 1<<20 {
			return
		}
		var b Map
		if json.Unmarshal(body, &b) != nil || b == nil {
			return // readBody refuses these before any parser runs
		}
		var c *Canon
		var e *apiErr
		api := [...]string{"openai", "ollama", "generate"}[mode%3]
		switch mode % 3 {
		case 0:
			c, e = parseOpenAI(b)
		case 1:
			c, e = parseOllama(b, false)
		default:
			c, e = parseOllama(b, true)
		}
		if e != nil {
			// SECURITY: a refusal is a client error with a fixed message, never a 5xx or an echo (CWE-209).
			if c != nil || e.status != 400 || e.code != "invalid_request" || !printableASCII(e.msg) {
				t.Fatalf("bad refusal: canon=%v status=%d code=%q msg=%q", c != nil, e.status, e.code, e.msg)
			}
			return
		}
		if c == nil {
			t.Fatal("no request and no error")
		}
		if c.Model == "" || len(c.Model) > 200 || c.API != api {
			t.Fatalf("model %q (%d bytes), api %q", c.Model, len(c.Model), c.API)
		}
		msgs := make([]any, len(c.Messages))
		for i, m := range c.Messages {
			msgs[i] = m
		}
		if s := ValidateMessages(msgs); s != "" {
			t.Fatalf("accepted messages fail validation: %s", s)
		}
		tools := make([]any, len(c.Tools))
		for i, m := range c.Tools {
			tools[i] = m
		}
		if s := ValidateTools(tools); s != "" {
			t.Fatalf("accepted tools fail validation: %s", s)
		}
		checkAcceptedOptions(t, api, c.Options)
		seen := map[string]bool{}
		for _, a := range c.Attachments {
			if a == "" || seen[a] {
				t.Fatalf("empty or duplicate attachment id %q", a)
			}
			seen[a] = true
		}
		if _, err := json.Marshal(Map{"messages": c.Messages, "tools": c.Tools, "options": c.Options}); err != nil {
			t.Fatalf("accepted request cannot be sent to a node: %v", err)
		}
	})
}

// ---- Admin plan-signing requests ------------------------------------------------------------------------

// refPlan is what decodePlanRef reads back.
type refPlan struct {
	PlanID, SessionID uint64
	Name, Digest      string
	LayerCount        uint32
	GatewayID         string
	Issued, Expires   uint64
	Nonce             [16]byte
	Stages            []PlanStage
	Sig               []byte
}

// decodePlanRef is an independent reader of the P2PGPU-PLAN-V1 wire form, written from the format
// description (C++ decode_plan): big-endian integers, u32 length-prefixed strings, the tag first, the
// signature last, no trailing bytes. It shares no code with the gateway's encoder on purpose.
func decodePlanRef(b []byte) (*refPlan, error) {
	off := 0
	need := func(n int) ([]byte, error) {
		if n < 0 || len(b)-off < n {
			return nil, errors.New("truncated")
		}
		v := b[off : off+n]
		off += n
		return v, nil
	}
	u16 := func() (uint16, error) {
		v, err := need(2)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint16(v), nil
	}
	u32 := func() (uint32, error) {
		v, err := need(4)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint32(v), nil
	}
	u64 := func() (uint64, error) {
		v, err := need(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(v), nil
	}
	str := func(max uint32) (string, error) {
		n, err := u32()
		if err != nil || n > max {
			return "", errors.New("bad string")
		}
		v, err := need(int(n))
		return string(v), err
	}
	var p refPlan
	var err error
	tag, err := str(64)
	if err != nil || tag != "P2PGPU-PLAN-V1" {
		return nil, errors.New("bad tag")
	}
	if p.PlanID, err = u64(); err != nil {
		return nil, err
	}
	if p.SessionID, err = u64(); err != nil {
		return nil, err
	}
	if p.Name, err = str(256); err != nil {
		return nil, err
	}
	if p.Digest, err = str(128); err != nil {
		return nil, err
	}
	if p.LayerCount, err = u32(); err != nil {
		return nil, err
	}
	if p.GatewayID, err = str(128); err != nil {
		return nil, err
	}
	if p.Issued, err = u64(); err != nil {
		return nil, err
	}
	if p.Expires, err = u64(); err != nil {
		return nil, err
	}
	nonce, err := need(16)
	if err != nil {
		return nil, err
	}
	copy(p.Nonce[:], nonce)
	n, err := u32()
	if err != nil || n > 64 {
		return nil, errors.New("bad stage count")
	}
	for i := uint32(0); i < n; i++ {
		var s PlanStage
		if s.Index, err = u16(); err != nil {
			return nil, err
		}
		if s.PeerID, err = str(128); err != nil {
			return nil, err
		}
		if s.DeviceIndex, err = u32(); err != nil {
			return nil, err
		}
		if s.LayerBegin, err = u32(); err != nil {
			return nil, err
		}
		if s.LayerEnd, err = u32(); err != nil {
			return nil, err
		}
		p.Stages = append(p.Stages, s)
	}
	sl, err := u32()
	if err != nil || sl != ed25519.SignatureSize {
		return nil, errors.New("bad signature length")
	}
	if p.Sig, err = need(int(sl)); err != nil {
		return nil, err
	}
	if off != len(b) {
		return nil, errors.New("trailing bytes")
	}
	return &p, nil
}

func FuzzPlanRequest(f *testing.F) {
	cfg := DefaultConfig()
	cfg.GatewayID = "gw-fuzz"
	cfg.PlanKeyFile = filepath.Join(f.TempDir(), "plan.key") // created owner-only by newPlanSigner
	ps, err := newPlanSigner(cfg, nil)
	if err != nil {
		f.Fatal(err)
	}
	ps.now = func() time.Time { return time.Unix(1794700000, 0) }
	good, _ := json.Marshal(goodReq())
	f.Add(good)
	f.Add([]byte(`{"model":{"name":"m","digest":"` + strings.Repeat("AB", 32) + `","layer_count":3},"stages":[{"peer_id":"a","device_index":0,"layer_begin":0,"layer_end":1},{"peer_id":"b","device_index":1023,"layer_begin":1,"layer_end":3}],"ttl_s":30}`))
	f.Add([]byte(`{"model":{"name":"m","digest":"` + strings.Repeat("0", 64) + `","layer_count":2},"stages":[{"peer_id":"a","layer_begin":0,"layer_end":1},{"peer_id":"a","layer_begin":1,"layer_end":2}]}`))
	f.Add([]byte(`{"model":{},"stages":[],"ttl_s":-1,"extra":1}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<20 {
			return
		}
		var b Map
		if json.Unmarshal(body, &b) != nil || b == nil {
			return
		}
		req, err := parsePlanRequest(b)
		if err != nil {
			if !printableASCII(err.Error()) {
				t.Fatalf("unprintable parse error %q", err.Error())
			}
			return
		}
		p, err := ps.sign(req)
		if err != nil {
			// SECURITY: refusals name the field, never echo the input (CWE-117, CWE-209), and an internal
			// error is impossible here (the CSPRNG and the key are fine).
			if errors.Is(err, errPlanInternal) || !printableASCII(err.Error()) {
				t.Fatalf("sign error %q", err.Error())
			}
			return
		}
		if err := p.validate(); err != nil {
			t.Fatalf("signed plan fails validation: %v", err)
		}
		if !ed25519.Verify(ps.pub, p.canonicalBytes(), p.Signature) {
			t.Fatal("signed plan does not verify")
		}
		enc := p.encode()
		if len(enc) > planMaxBytes {
			t.Fatalf("plan of %d bytes is over the Open-frame bound %d", len(enc), planMaxBytes)
		}
		r, err := decodePlanRef(enc)
		if err != nil {
			t.Fatalf("reference decoder refuses the plan: %v", err)
		}
		if r.PlanID != p.PlanID || r.SessionID != p.SessionID || r.Name != p.Model.Name || r.Digest != p.Model.Digest ||
			r.LayerCount != p.Model.LayerCount || r.GatewayID != p.GatewayID || int64(r.Issued) != p.IssuedAt ||
			int64(r.Expires) != p.ExpiresAt || r.Nonce != p.Nonce || !bytes.Equal(r.Sig, p.Signature) ||
			len(r.Stages) != len(p.Stages) {
			t.Fatal("reference decoder reads different header fields")
		}
		for i := range r.Stages {
			if r.Stages[i] != p.Stages[i] {
				t.Fatalf("stage %d differs: %+v vs %+v", i, r.Stages[i], p.Stages[i])
			}
		}
	})
}

// ---- Node port --------------------------------------------------------------------------------------------

// fuzzNodeSeed is the public TEST-ONLY seed of the fuzzing node's identity key.
var fuzzNodeSeed = sha256.Sum256([]byte("p2p-ai gateway node-port fuzz seed (TEST ONLY)"))

// fuzzAttach is a gateway with node attachment on and one attached node, driven in-process.
type fuzzAttach struct {
	h       http.Handler
	peer    string
	pubHex  string
	session string
}

func (fa *fuzzAttach) do(path, bearerTok string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.10:40000" // TEST-NET-1 (RFC 5737)
	if bearerTok != "" {
		req.Header.Set("Authorization", "Bearer "+bearerTok)
	}
	rec := httptest.NewRecorder()
	fa.h.ServeHTTP(rec, req)
	return rec
}

// newFuzzAttach builds the gateway the way setupAttach does, with the pre-auth limits raised so that the fuzzer
// reaches the message handlers (the limits themselves are covered by node_attach_test.go), and attaches the
// fuzzing node with a real hello, auth and capabilities exchange.
func newFuzzAttach(tb testing.TB) *fuzzAttach {
	tb.Helper()
	dir := tb.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey, cfg.EnrollToken, cfg.SigningKey = adminKey, enroll, signKey
	// SECURITY: keep tests isolated from production /data paths so non-root runs work (CWE-276).
	cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(dir, "attachments"), filepath.Join(dir, "workspaces")
	cfg.IPRateRPS, cfg.IPRateBurst = 1e12, 1e12
	cfg.AuthFailLimit = 1 << 30
	cfg.NodeListen = "127.0.0.1:0"
	cfg.NodeKeyFile = filepath.Join(dir, "gateway-node.key")
	cfg.NodePubKeyFile = filepath.Join(dir, "gateway_public_key_hex")
	cfg.HeartbeatTimeoutSec, cfg.NodeTimeoutSec = 5, 5
	if err := cfg.Validate(); err != nil {
		tb.Fatal(err)
	}
	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(gw.Close)
	priv := ed25519.NewKeyFromSeed(fuzzNodeSeed[:])
	pub := priv.Public().(ed25519.PublicKey)
	fa := &fuzzAttach{h: gw.NodeAttachHandler(), peer: sha256Hex(pub)[:40], pubHex: hex.EncodeToString(pub)}
	cn := bytes.Repeat([]byte{0x42}, 32)
	hello, _ := json.Marshal(Map{"protocol_version": 1, "client_nonce_hex": hex.EncodeToString(cn),
		"identity": Map{"peer_id": fa.peer, "public_key_hex": fa.pubHex, "key_algorithm": "ed25519"}})
	rec := fa.do("/v1/node/hello", enroll, hello)
	var m Map
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &m) != nil {
		tb.Fatalf("hello = %d %s", rec.Code, rec.Body.String())
	}
	sn, _ := hex.DecodeString(m["server_nonce_hex"].(string))
	auth, _ := json.Marshal(Map{"peer_id": fa.peer, "signature_hex": hex.EncodeToString(ed25519.Sign(priv, authBytes(cn, sn, cfg.GatewayID)))})
	if rec = fa.do("/v1/node/auth", "", auth); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &m) != nil {
		tb.Fatalf("auth = %d %s", rec.Code, rec.Body.String())
	}
	fa.session, _ = m["session_token"].(string)
	if rec = fa.do("/v1/node/capabilities", fa.session, fa.capsBody()); rec.Code != 200 {
		tb.Fatalf("capabilities = %d %s", rec.Code, rec.Body.String())
	}
	return fa
}

func (fa *fuzzAttach) capsBody() []byte {
	b, _ := json.Marshal(Map{"peer_id": fa.peer, "node_name": "fuzz-node", "cpu_cores": 4, "system_ram_bytes": 16 << 30,
		"devices": []Map{{"index": 0, "model": "cpu", "vram_total_bytes": 0, "backend": "cpu"}},
		"loaded":  []Map{{"name": "m", "digest": strings.Repeat("a", 64)}}})
	return b
}

// nodePaths are the node-port endpoints the fuzzer posts to, with the credential each one expects.
var nodePaths = [...]string{"/v1/node/hello", "/v1/node/auth", "/v1/node/capabilities", "/v1/node/heartbeat",
	"/v1/node/events", "/v1/node/command_result"}

// nodeStatuses are the answers the node port may give. 500 means a handler panicked (or the CSPRNG failed).
var nodeStatuses = map[int]bool{200: true, 400: true, 401: true, 403: true, 404: true, 409: true, 413: true,
	429: true, 503: true}

func FuzzNodeAttachMessages(f *testing.F) {
	prev := log.Writer()
	log.SetOutput(io.Discard) // the handlers log every refusal; keep fuzzing output readable
	f.Cleanup(func() { log.SetOutput(prev) })
	fa := newFuzzAttach(f)
	hello, _ := json.Marshal(Map{"protocol_version": 1, "client_nonce_hex": strings.Repeat("11", 32),
		"identity": Map{"peer_id": fa.peer, "public_key_hex": fa.pubHex, "key_algorithm": "ed25519"}})
	f.Add(uint8(0), hello)
	f.Add(uint8(1), []byte(`{"peer_id":"`+fa.peer+`","signature_hex":"`+strings.Repeat("00", 64)+`"}`))
	f.Add(uint8(2), fa.capsBody())
	f.Add(uint8(3), []byte(`{"status":{"active_jobs":1,"loaded":[{"name":"m","digest":"`+strings.Repeat("b", 64)+`"}]}}`))
	f.Add(uint8(4), []byte(`{"job_id":"j1","event":{"type":"token","text":"hi"}}`))
	f.Add(uint8(5), []byte(`{"command_id":"c1","ok":true,"capabilities":{"loaded":[]}}`))
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		if len(body) > 1<<20 {
			return
		}
		i := int(which) % len(nodePaths)
		tok := fa.session
		switch i {
		case 0:
			tok = enroll
		case 1:
			tok = ""
		}
		rec := fa.do(nodePaths[i], tok, body)
		if !nodeStatuses[rec.Code] {
			t.Fatalf("%s answered %d: %s", nodePaths[i], rec.Code, rec.Body.String())
		}
		var m Map
		if json.Unmarshal(rec.Body.Bytes(), &m) != nil || m == nil {
			t.Fatalf("%s answered a non-object body %q", nodePaths[i], rec.Body.String())
		}
		// SECURITY: no input from the network can end or take over an attached node's session (CWE-287,
		// CWE-384): a heartbeat with the real token must still be accepted.
		if hb := fa.do("/v1/node/heartbeat", fa.session, []byte(`{}`)); hb.Code != 200 {
			t.Fatalf("session lost after %s: heartbeat = %d", nodePaths[i], hb.Code)
		}
	})
}

// ---- Node job results ------------------------------------------------------------------------------------

func gzipB64(tb testing.TB, raw []byte) string {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		tb.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		tb.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func FuzzDecodeResult(f *testing.F) {
	text := []byte("Paris is the capital of France.")
	sum := sha256.Sum256(text)
	f.Add(gzipB64(f, text), hex.EncodeToString(sum[:]))
	f.Add(gzipB64(f, text), strings.ToUpper(hex.EncodeToString(sum[:])))
	f.Add(gzipB64(f, text), "")
	f.Add(gzipB64(f, bytes.Repeat([]byte{0}, 1<<16)), "") // compresses about 1000:1
	f.Add("not base64!", "")
	f.Fuzz(func(t *testing.T, b64, want string) {
		raw, ok := decodeResult(Map{"result_gzip_b64": b64, "result_sha256": want})
		if !ok {
			if raw != "" {
				t.Fatal("refused result returned data")
			}
			return
		}
		// SECURITY: the gzip bomb cap holds (CWE-409), and a digest the node sent is enforced (CWE-345).
		if len(raw) > maxResultBytes {
			t.Fatalf("result of %d bytes is over the %d cap", len(raw), maxResultBytes)
		}
		if want != "" {
			got := sha256.Sum256([]byte(raw))
			if hex.EncodeToString(got[:]) != strings.ToLower(want) {
				t.Fatal("result accepted with a digest that does not match")
			}
		}
	})
}

// ---- Shared registry records (Redis) ---------------------------------------------------------------------

func FuzzDecodeSharedNode(f *testing.F) {
	rec, _ := json.Marshal(nodeRecord{ID: "0123456789abcdef", Name: "node-1", Kind: "gpu", Endpoint: "https://node.example.org:11434",
		TokenHash: strings.Repeat("c", 64), VRAMGB: 24, RAMGB: 64, CPUCores: 16})
	f.Add("0123456789abcdef", string(rec), `["llama3.2:1b"]`, 1794700000.0, "", false)
	f.Add("0123456789abcdef", string(rec), ``, -1.0, "trusted", true)
	f.Add("0123456789abcdef", string(rec), `[]`, 1.0, "PRIVATE", false)
	private, _ := json.Marshal(nodeRecord{ID: "fedcba9876543210", Name: "n", Kind: "cpu", Endpoint: "http://127.0.0.1:11434",
		TokenHash: strings.Repeat("d", 64)})
	f.Add("fedcba9876543210", string(private), `[]`, 0.0, "public", false)
	// override is the admin level from the P:nodetrust hash (trust.go).
	f.Fuzz(func(t *testing.T, id, raw, models string, seen float64, override string, allowPrivate bool) {
		rule := nodeAddrRule{allowPrivate: allowPrivate}
		sn, err := decodeSharedNode(id, raw, models, seen, override, rule)
		if err != nil {
			if sn != nil || !printableASCII(err.Error()) {
				t.Fatalf("bad refusal %v %q", sn != nil, err.Error())
			}
			return
		}
		// SECURITY: Redis content can never widen what the HTTP API accepts (CWE-918, CWE-20).
		if ep, msg := rule.check(sn.rec.Endpoint); msg != "" || ep != sn.rec.Endpoint {
			t.Fatalf("endpoint %q accepted from Redis: %q %s", sn.rec.Endpoint, ep, msg)
		}
		if sn.rec.ID != id || len(sn.models) > 256 || math.IsNaN(sn.seen) || math.IsInf(sn.seen, 0) || sn.seen < 0 {
			t.Fatalf("out-of-range record accepted: id=%q models=%d seen=%v", sn.rec.ID, len(sn.models), sn.seen)
		}
		// SECURITY: only an exact level name is ever in force, and an admin override wins over
		// the record (CWE-20, CWE-807).
		if _, ok := ParseTrust(sn.trust); sn.trust != "" && !ok {
			t.Fatalf("invalid trust level %q accepted from Redis", sn.trust)
		}
		if override != "" && sn.trust != override {
			t.Fatalf("override %q not in force (got %q)", override, sn.trust)
		}
		for _, m := range sn.models {
			if len(m) >= 200 {
				t.Fatalf("model name of %d bytes accepted", len(m))
			}
		}
	})
}

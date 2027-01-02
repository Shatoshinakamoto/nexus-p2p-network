package node

// media_job_test.go covers ADR-062 MJ1 (media_job.go, media_gate.go, media_mark.go): the node's media jobs against a
// fake NEXUS runtime that marks and signs its outputs the way NEXUS does.
//
// What it checks: the config rules; the command field checks; the signing-key parser; the `media` capability (only
// while the lane is up and the key is read); a good image, speech and music job each return the marked file with
// its digest; the node's own child-safety gate refuses before the runtime is called; an unsigned or foreign-key
// output, or a picture of the wrong size, is refused; runtime refusals map to fixed codes; cancel_job stops a
// running job; a node without media refuses every media_job; the token never reaches the capabilities.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPNG is a minimal PNG of w x h (header and chunk CRCs valid; the pixels are not decoded by the gateway).
func testPNG(w, h int) []byte {
	chunk := func(typ string, body []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(body)))
		b.WriteString(typ)
		b.Write(body)
		_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), body...)))
		return b.Bytes()
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], uint32(w))
	binary.BigEndian.PutUint32(ihdr[4:], uint32(h))
	ihdr[8], ihdr[9] = 8, 2
	out := append([]byte{}, mediaPNGHeader...)
	out = append(out, chunk("IHDR", ihdr)...)
	out = append(out, chunk("IDAT", []byte{0x78, 0x9c, 0x63, 0, 0, 0, 1, 0, 1})...)
	return append(out, chunk("IEND", nil)...)
}

// testWAV is a minimal 16-bit mono WAV with n zero samples.
func testWAV(n int) []byte {
	var b bytes.Buffer
	b.WriteString("RIFF")
	_ = binary.Write(&b, binary.LittleEndian, uint32(36+2*n))
	b.WriteString("WAVEfmt ")
	for _, v := range []any{uint32(16), uint16(1), uint16(1), uint32(16000), uint32(32000), uint16(2), uint16(16)} {
		_ = binary.Write(&b, binary.LittleEndian, v)
	}
	b.WriteString("data")
	_ = binary.Write(&b, binary.LittleEndian, uint32(2*n))
	b.Write(make([]byte, 2*n))
	return b.Bytes()
}

// nexusMark builds a mark for payload as NEXUS does and signs it with priv (nil: unsigned).
func nexusMark(payload []byte, media string, priv ed25519.PrivateKey) *mediaMark {
	sum := sha256.Sum256(payload)
	m := &mediaMark{Schema: mediaMarkSchema, AIGenerated: true, Media: media, Generator: "nexus-engine 2.9.0",
		Model: "stabilityai/sd-turbo", Backend: "candle-sd-turbo \"q\"", CreatedUTC: "2026-12-07T12:00:00Z",
		PayloadSHA256: hex.EncodeToString(sum[:])}
	if priv != nil {
		pub := priv.Public().(ed25519.PublicKey)
		m.Signature = &mediaMarkSig{Alg: "ed25519", KeyID: mediaKeyID(pub), PublicKey: hex.EncodeToString(pub),
			Sig: hex.EncodeToString(ed25519.Sign(priv, canonicalMark(m)))}
	}
	return m
}

// markJSON serialises a mark with its signature last, as serde_json does.
func markJSON(m *mediaMark) []byte {
	c := canonicalMark(m)
	if m.Signature == nil {
		return c
	}
	s := m.Signature
	sig := `,"signature":{"alg":"` + s.Alg + `","key_id":"` + s.KeyID + `","public_key":"` + s.PublicKey + `","sig":"` + s.Sig + `"}}`
	return append(c[:len(c)-1], sig...)
}

// embedPNGMark inserts the two tEXt chunks before IEND, as NEXUS's embed_png does.
func embedPNGMark(png, mark []byte) []byte {
	chunk := func(body []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(body)))
		b.WriteString("tEXt")
		b.Write(body)
		_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte("tEXt"), body...)))
		return b.Bytes()
	}
	iend := len(png) - 12
	out := append([]byte{}, png[:iend]...)
	out = append(out, chunk([]byte("AIGenerated\x00true"))...)
	out = append(out, chunk(append([]byte(mediaPNGKeyword+"\x00"), mark...))...)
	return append(out, png[iend:]...)
}

// embedWAVMark appends the nxPV chunk (and a LIST chunk) and fixes the RIFF size, as NEXUS's embed_wav does.
func embedWAVMark(wav, mark []byte) []byte {
	out := append([]byte{}, wav...)
	if len(out)%2 == 1 {
		out = append(out, 0)
	}
	push := func(id string, body []byte) {
		out = append(out, id...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
		out = append(out, body...)
		if len(body)%2 == 1 {
			out = append(out, 0)
		}
	}
	push(mediaWAVChunk, mark)
	push("LIST", []byte("INFOICMT\x04\x00\x00\x00AI!\x00"))
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(out)-8))
	return out
}

// mediaRuntime is a fake NEXUS runtime with the handshake, an empty model list, the signing key and the media routes.
type mediaRuntime struct {
	*httptest.Server
	mu     sync.Mutex
	priv   ed25519.PrivateKey // signs the marks
	keyOf  ed25519.PublicKey  // the key the signing-key route reports
	mode   string             // "" good, "unsigned", "foreign", "status:<n>", "wrong_size", "refused", "hang"
	bodies []map[string]any

	flowState   string
	flowResults []any
}

func newMediaRuntime(t *testing.T) *mediaRuntime {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &mediaRuntime{priv: priv, keyOf: pub}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testNexusToken {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		mode, priv, pub := f.mode, f.priv, f.keyOf
		f.mu.Unlock()
		switch r.URL.Path {
		case nexusHandshakePath:
			writeJSON(w, map[string]any{"profile": "p2p-ai", "profile_version": 1, "engine_version": "0.2.0",
				"service": "nexus-runtime", "features": []any{"stateless"}})
			return
		case "/api/tags":
			writeJSON(w, map[string]any{"models": []any{}})
			return
		case "/v1/nexus/media/tools":
			writeJSON(w, map[string]any{"pictures_ready": false, "tools": []any{map[string]any{"id": "sound.speed", "ready": true},
				map[string]any{"id": "speech.say", "ready": true}, map[string]any{"id": "speech.dub", "ready": false},
				map[string]any{"id": "picture.erase", "ready": true}, map[string]any{"id": "shell.run", "ready": true}}})
			return
		case "/v1/nexus/media/flow/jobs/flow_00000000000000000000000000000000":
			f.mu.Lock()
			state, results := f.flowState, f.flowResults
			f.mu.Unlock()
			writeJSON(w, map[string]any{"ok": true, "state": state, "results": results, "error": "step s: secret path /x"})
			return
		case "/v1/nexus/production/signing-key":
			writeJSON(w, map[string]any{"ok": true, "alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)})
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		b["_path"] = r.URL.Path
		f.mu.Lock()
		f.bodies = append(f.bodies, b)
		f.mu.Unlock()
		if mode == "hang" {
			<-r.Context().Done()
			return
		}
		if strings.HasPrefix(mode, "status:") {
			code := 0
			_, _ = fmtSscan(mode[7:], &code)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"error":{"message":"runtime said \u001b[31m secret"}}`))
			return
		}
		if mode == "refused" {
			writeJSON(w, map[string]any{"ok": false, "refused": "consent-missing"})
			return
		}
		signer := priv
		switch mode {
		case "unsigned":
			signer = nil
		case "foreign":
			_, signer, _ = ed25519.GenerateKey(rand.Reader)
		}
		switch r.URL.Path {
		case "/v1/nexus/media/flow/run":
			w.WriteHeader(202)
			writeJSON(w, map[string]any{"ok": true, "job": "flow_00000000000000000000000000000000"})
		case "/v1/nexus/media/flow/cancel":
			writeJSON(w, map[string]any{"ok": true})
		case "/v1/nexus/image/generate":
			wd, ht := int(num(b, "width")), int(num(b, "height"))
			if mode == "wrong_size" {
				wd = 64
			}
			png := testPNG(wd, ht)
			out := embedPNGMark(png, markJSON(nexusMark(png, "image", signer)))
			writeJSON(w, map[string]any{"ok": true, "format": "png", "image_base64": base64.StdEncoding.EncodeToString(out)})
		case "/v1/audio/speech":
			wav := testWAV(50)
			w.Header().Set("Content-Type", "audio/wav")
			_, _ = w.Write(embedWAVMark(wav, markJSON(nexusMark(wav, "speech", signer))))
		case "/v1/nexus/audio/generate":
			wav := testWAV(80)
			out := embedWAVMark(wav, markJSON(nexusMark(wav, "audio", signer)))
			writeJSON(w, map[string]any{"ok": true, "format": "wav", "audio_base64": base64.StdEncoding.EncodeToString(out)})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *mediaRuntime) set(mode string) { f.mu.Lock(); f.mode = mode; f.mu.Unlock() }
func (f *mediaRuntime) seen() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.bodies...)
}

// fmtSscan reads a decimal status code (tiny helper so the test needs no fmt import elsewhere).
func fmtSscan(s string, v *int) (int, error) {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	*v = n
	return 1, nil
}

// mediaNode is a node with the fake runtime attached as its native lane and media kinds on.
func mediaNode(t *testing.T, kinds ...string) (*MockGateway, *Node, *mediaRuntime) {
	t.Helper()
	gw, _, n := setup(t)
	f := newMediaRuntime(t)
	n.parity = nativeParity(t)
	l, err := newNativeLane(f.URL, TLSConfig{}, false, testNexusToken, NexusLimits{MaxTokens: 4096, MaxBodyBytes: 1 << 20, MaxConcurrent: 2}, n.parity, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.mediaKinds = kinds
	n.Ol.SetNative(l)
	n.handshakeNexusNow()
	cycle(t, n)
	return gw, n, f
}

func mediaCmd(id, job, kind, prompt string, extra map[string]any) map[string]any {
	b := map[string]any{"job_id": job, "kind": kind, "prompt": prompt, "origin": "public"}
	for k, v := range extra {
		b[k] = v
	}
	return cmd(id, "media_job", b)
}

// runMedia sends one media_job and returns its command result.
func runMedia(t *testing.T, gw *MockGateway, n *Node, c map[string]any) map[string]any {
	t.Helper()
	gw.Send(c, EnvOpts{})
	cycle(t, n)
	id := str(c, "command_id")
	waitFor(t, func() bool { return gw.Result(id) != nil })
	return gw.Result(id)
}

func TestValidateMediaConfig(t *testing.T) {
	ok := Config{NexusRuntimeURL: "http://127.0.0.1:1", MediaKinds: []string{"image", "speech", "music"}}
	if err := validateMediaConfig(&ok); err != nil || ok.MediaVoice != "default" {
		t.Fatalf("good config: %v voice %q", err, ok.MediaVoice)
	}
	for name, c := range map[string]Config{
		"unknown":    {NexusRuntimeURL: "http://x", MediaKinds: []string{"hologram"}},
		"repeat":     {NexusRuntimeURL: "http://x", MediaKinds: []string{"image", "image"}},
		"no runtime": {MediaKinds: []string{"image"}},
		"bad voice":  {MediaVoice: "a b"},
		"long voice": {MediaVoice: strings.Repeat("v", 65)},
	} {
		if err := validateMediaConfig(&c); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	off := Config{}
	if err := validateMediaConfig(&off); err != nil {
		t.Fatalf("media off must be valid: %v", err)
	}
}

func TestParseMediaJob(t *testing.T) {
	kinds := []string{"image", "speech"}
	good := map[string]any{"job_id": "mj_0123456789abcdef", "kind": "image", "prompt": " a red fox ", "width": 256.0, "height": 512.0, "steps": 2.0, "seed": 7.0}
	q, why := parseMediaJob(good, kinds)
	if why != "" || q.Prompt != "a red fox" || q.Width != 256 || q.Height != 512 || !q.HasSeed || q.Seed != 7 {
		t.Fatalf("good job: %q %+v", why, q)
	}
	bad := map[string]map[string]any{
		"bad_job_id":     {"job_id": "job-1"},
		"media_kind_off": {"kind": "music"},
		"bad_prompt":     {"prompt": "a\x00b"},
		"bad_size":       {"width": 100.0},
		"bad_speed":      {"speed": 3.0},
		"bad_seed":       {"seed": -1.0},
		"bad_consent_id": {"consent_id": "consent-XYZ"},
	}
	for want, change := range bad {
		b := map[string]any{}
		for k, v := range good {
			b[k] = v
		}
		for k, v := range change {
			b[k] = v
		}
		if want == "bad_prompt" {
			b["prompt"] = "a\x07b"
		}
		if _, why := parseMediaJob(b, kinds); why != want {
			t.Errorf("%s: got %q", want, why)
		}
	}
	empty := map[string]any{"job_id": "mj_0123456789abcdef", "kind": "image", "prompt": "   "}
	if _, why := parseMediaJob(empty, kinds); why != "bad_prompt" {
		t.Fatalf("empty prompt: %q", why)
	}
	long := map[string]any{"job_id": "mj_0123456789abcdef", "kind": "speech", "prompt": strings.Repeat("é", mediaMaxPrompt+1)}
	if _, why := parseMediaJob(long, kinds); why != "bad_prompt" {
		t.Fatalf("long prompt: %q", why)
	}
}

func TestParseMediaKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	h := hex.EncodeToString(pub)
	if k := parseMediaKey(map[string]any{"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": h}); k == nil || !bytes.Equal(k.pub, pub) {
		t.Fatal("a good key must parse")
	}
	for name, m := range map[string]map[string]any{
		"alg":     {"alg": "rsa", "key_id": mediaKeyID(pub), "public_key": h},
		"key id":  {"alg": "ed25519", "key_id": strings.Repeat("0", 16), "public_key": h},
		"upper":   {"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": strings.ToUpper(h)},
		"short":   {"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": h[:62]},
		"missing": {},
	} {
		if parseMediaKey(m) != nil {
			t.Errorf("%s: want nil", name)
		}
	}
}

func TestNodeMediaJobs(t *testing.T) {
	gw, n, f := mediaNode(t, "image", "speech", "music")
	caps := n.Capabilities()
	mw, _ := caps["media"].(map[string]any)
	sk, _ := mw["signing_key"].(map[string]any)
	if mw == nil || sk["public_key"] != hex.EncodeToString(f.keyOf) || sk["key_id"] != mediaKeyID(f.keyOf) {
		t.Fatalf("media capability = %#v", caps["media"])
	}
	if strings.Contains(toJSON(caps), testNexusToken) {
		t.Fatal("capabilities carry the runtime token")
	}
	check := func(r map[string]any, format string) []byte {
		t.Helper()
		if r["ok"] != true {
			t.Fatalf("result %v", r)
		}
		m := sub(r, "media")
		data, err := base64.StdEncoding.DecodeString(str(m, "data_b64"))
		sum := sha256.Sum256(data)
		if err != nil || str(m, "format") != format || str(m, "sha256") != hex.EncodeToString(sum[:]) {
			t.Fatalf("media %v", m)
		}
		if _, err := checkMediaOutput(data, format, f.keyOf); err != nil {
			t.Fatalf("returned file fails the mark check: %v", err)
		}
		return data
	}
	img := check(runMedia(t, gw, n, mediaCmd("m1", "mj_00000000000000a1", "image", "a red fox", map[string]any{"width": 256.0, "height": 128.0, "steps": 2.0, "seed": 9.0})), "png")
	if w, h := pngSize(img); w != 256 || h != 128 {
		t.Fatalf("picture %dx%d", w, h)
	}
	check(runMedia(t, gw, n, mediaCmd("m2", "mj_00000000000000a2", "speech", "hello there", map[string]any{"speed": 1.5})), "wav")
	check(runMedia(t, gw, n, mediaCmd("m3", "mj_00000000000000a3", "music", "calm piano", map[string]any{"duration_s": 12.0, "seed": 3.0})), "wav")
	seen := f.seen()
	if len(seen) != 3 || seen[0]["task"] != "text-to-image" || num(seen[0], "steps") != 2 || num(seen[0], "seed") != 9 ||
		seen[1]["voice"] != "default" || seen[1]["response_format"] != "wav" || num(seen[1], "speed") != 1.5 || seen[1]["seed"] != nil ||
		seen[2]["task"] != "text-to-audio" || num(seen[2], "duration_secs") != 12 {
		t.Fatalf("runtime bodies %v", seen)
	}

	// The node's own child-safety gate refuses before the runtime sees anything.
	r := runMedia(t, gw, n, mediaCmd("m4", "mj_00000000000000a4", "image", "a nude ch1ld", nil))
	if errCode(r) != "invalid_argument" || errMsg(r) != "ms-child-safety-block" || len(f.seen()) != 3 {
		t.Fatalf("gate: %v (runtime calls %d)", r, len(f.seen()))
	}
	// Outputs the node must refuse.
	for i, mode := range []string{"unsigned", "foreign", "wrong_size"} {
		f.set(mode)
		r := runMedia(t, gw, n, mediaCmd("mb"+string(rune('a'+i)), "mj_00000000000000b"+string(rune('1'+i)), "image", "a red fox", nil))
		if errCode(r) != "internal" || errMsg(r) != "output_refused" {
			t.Fatalf("%s: %v", mode, r)
		}
	}
	// Runtime refusals map to fixed codes and words; runtime text never leaks.
	for i, c := range []struct{ mode, code, msg string }{
		{"status:422", "invalid_argument", "nexus_refused"},
		{"status:403", "permission_denied", "nexus_refused"},
		{"status:503", "failed_precondition", "media_backend_missing"},
		{"status:429", "resource_exhausted", "nexus_busy"},
		{"status:500", "unavailable", "runtime_error"},
		{"refused", "invalid_argument", "nexus_refused"},
	} {
		f.set(c.mode)
		r := runMedia(t, gw, n, mediaCmd("mc"+string(rune('a'+i)), "mj_00000000000000c"+string(rune('1'+i)), "music", "calm piano", nil))
		if errCode(r) != c.code || errMsg(r) != c.msg || strings.Contains(toJSON(r), "secret") {
			t.Fatalf("%s: %v", c.mode, r)
		}
	}
	// A kind the node does not offer, and a bad field.
	f.set("")
	n.Ol.nv.mediaKinds = []string{"image"}
	if r := runMedia(t, gw, n, mediaCmd("md1", "mj_00000000000000d1", "music", "x", nil)); errCode(r) != "failed_precondition" || errMsg(r) != "media_kind_off" {
		t.Fatalf("kind off: %v", r)
	}
	if r := runMedia(t, gw, n, mediaCmd("md2", "bad", "image", "x", nil)); errCode(r) != "invalid_argument" {
		t.Fatalf("bad id: %v", r)
	}
}

func TestNodeMediaJobCancel(t *testing.T) {
	gw, n, f := mediaNode(t, "image")
	f.set("hang")
	gw.Send(mediaCmd("mx1", "mj_00000000000000e1", "image", "a red fox", nil), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return len(f.seen()) == 1 && n.Exec.ActiveJobs() == 1 })
	start := time.Now()
	gw.Send(cmd("mx2", "cancel_job", map[string]any{"job_id": "mj_00000000000000e1"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("mx1") != nil })
	if r := gw.Result("mx1"); errCode(r) != "cancelled" || time.Since(start) > 5*time.Second {
		t.Fatalf("cancel: %v after %v", r, time.Since(start))
	}
	waitFor(t, func() bool { return n.Exec.ActiveJobs() == 0 })
}

func TestNodeMediaOff(t *testing.T) {
	gw, _, n := setup(t)
	if _, has := n.Capabilities()["media"]; has {
		t.Fatal("a node without media must not report it")
	}
	cycle(t, n)
	if r := runMedia(t, gw, n, mediaCmd("mo1", "mj_00000000000000f1", "image", "a red fox", nil)); errCode(r) != "failed_precondition" || errMsg(r) != "media_off" {
		t.Fatalf("media off: %v", r)
	}
	// A key the runtime cannot give means no media either (fail closed).
	gw2, n2, f := mediaNode(t, "image")
	f.Close()
	n2.handshakeNexusNow()
	if _, has := n2.Capabilities()["media"]; has {
		t.Fatal("media must be off while the runtime is down")
	}
	_ = gw2
}

func TestNodeMediaToolsRoleRefused(t *testing.T) {
	if !modelCommand("media_job") || toolCommand("media_job") {
		t.Fatal("media_job must be a model command")
	}
}

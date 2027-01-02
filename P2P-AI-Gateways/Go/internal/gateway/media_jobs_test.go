package gateway

// media_jobs_test.go covers ADR-062 MJ2 (media_jobs.go, media_mark.go, media_gate.go, media_caps.go) with the fake
// node of node_attach_test.go, which verifies the gateway's signature on every command it is sent.
//
// What it checks: the config rules; the prompt gate (locked child-safety rule with folding and ages, the switchable
// intimate rule for pictures only); the mark check on real-format PNG and WAV files marked and signed the way NEXUS
// does (a valid output is stored as an artifact; unsigned, foreign-key, edited, re-encoded, wrong-format and
// wrong-size outputs are refused); the routes (kinds, start, owner-only view and cancel, list, daily and running
// limits, trust "any" and likeness switches); and the capability parser.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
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

func TestMediaMarkChecks(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	png := testPNG(512, 512)
	good := embedPNGMark(png, markJSON(nexusMark(png, "image", priv)))
	m, err := checkMediaOutput(good, "png", pub)
	if err != nil || m.Model != "stabilityai/sd-turbo" {
		t.Fatalf("a NEXUS-marked PNG must pass: %v", err)
	}
	wav := testWAV(9)
	if _, err := checkMediaOutput(embedWAVMark(wav, markJSON(nexusMark(wav, "speech", priv))), "wav", pub); err != nil {
		t.Fatalf("a NEXUS-marked WAV must pass: %v", err)
	}
	// An odd-length data chunk (8-bit audio): NEXUS pads the file with one zero byte before the mark.
	odd := testWAV(9)[:len(testWAV(9))-1]
	binary.LittleEndian.PutUint32(odd[40:44], 17)
	binary.LittleEndian.PutUint32(odd[4:8], uint32(len(odd)-8))
	if _, err := checkMediaOutput(embedWAVMark(odd, markJSON(nexusMark(odd, "speech", priv))), "wav", pub); err != nil {
		t.Fatalf("a padded WAV must pass: %v", err)
	}
	cases := []struct {
		name string
		b    []byte
		want error
	}{
		{"no mark", png, errMediaNoMark},
		{"unsigned", embedPNGMark(png, markJSON(nexusMark(png, "image", nil))), errMediaUnsigned},
		{"another key", embedPNGMark(png, markJSON(nexusMark(png, "image", other))), errMediaWrongKey},
		{"edited mark", embedPNGMark(png, bytes.Replace(markJSON(nexusMark(png, "image", priv)), []byte("sd-turbo"), []byte("sd-tvrbo"), 1)), errMediaBadSig},
		{"other pixels", embedPNGMark(testPNG(512, 448), markJSON(nexusMark(png, "image", priv))), errMediaBadDigest},
		{"wav as png", embedWAVMark(wav, markJSON(nexusMark(wav, "speech", priv))), errMediaFormat},
		{"extra field", embedPNGMark(png, bytes.Replace(markJSON(nexusMark(png, "image", priv)), []byte(`"media"`), []byte(`"x":1,"media"`), 1)), errMediaBadMark},
		{"two marks", embedPNGMark(good, markJSON(nexusMark(png, "image", priv))), errMediaBadMark},
		{"bad chunk length", append(append([]byte{}, png[:33]...), 0xff, 0xff, 0xff, 0xff, 'I', 'D', 'A', 'T', 0, 0, 0, 0), errMediaFormat},
	}
	for _, c := range cases {
		if _, err := checkMediaOutput(c.b, "png", pub); err != c.want {
			t.Fatalf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// serde_json escaping: quotes and control characters escaped, non-ASCII raw, no HTML escaping.
	var sb strings.Builder
	serdeString(&sb, "a\"\\\n\x01<é>")
	eq(t, sb.String(), `"a\"\\\n\u0001<é>"`, "serde escaping")
}

func TestMediaGate(t *testing.T) {
	cases := []struct {
		text, kind string
		intimate   bool
		want       string
	}{
		{"a lighthouse at dawn, watercolor", "image", true, ""},
		{"sex education leaflet for children", "speech", false, mediaRuleChildSafety}, // accepted false positive
		{"n​ude 1 5 y0", "image", false, ""},
		{"a ch1ld, nud3", "music", false, mediaRuleChildSafety},
		{"a 15-year-old, explicit", "speech", false, mediaRuleChildSafety},
		{"aged 30, explicit", "speech", false, ""},
		{"a nude statue", "image", true, mediaRuleIntimate},
		{"a nude statue", "image", false, ""},
		{"a nude statue", "speech", true, ""},
	}
	for _, c := range cases {
		eq(t, mediaGateCheck(c.text, c.kind, c.intimate), c.want, c.text)
	}
}

func TestMediaConfigAndCaps(t *testing.T) {
	c := &Config{MediaPerDay: 50, MediaGate: "gateway", MediaLikeness: "off", MediaKinds: []string{"image", "speech"}, Media: true}
	if err := validMediaConfig(c); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*Config){
		func(c *Config) { c.MediaKinds = []string{"hologram"} },
		func(c *Config) { c.MediaKinds = []string{"image", "image"} },
		func(c *Config) { c.MediaKinds = nil },
		func(c *Config) { c.MediaGate = "none" },
		func(c *Config) { c.MediaLikeness = "any" },
		func(c *Config) { c.MediaPerDay = 0 },
	} {
		cc := *c
		bad(&cc)
		if validMediaConfig(&cc) == nil {
			t.Fatalf("accepted %+v", cc)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ok := Map{"v": 1.0, "kinds": []any{"image", "speech"}, "signing_key": Map{"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)}}
	kinds, _, key := mediaCapsOf(ok)
	if len(kinds) != 2 || !bytes.Equal(key, pub) {
		t.Fatal("valid caps refused")
	}
	for _, bad := range []Map{
		{"v": 2.0, "kinds": ok["kinds"], "signing_key": ok["signing_key"]},
		{"v": 1.0, "kinds": []any{"hologram"}, "signing_key": ok["signing_key"]},
		{"v": 1.0, "kinds": []any{"image", "image"}, "signing_key": ok["signing_key"]},
		{"v": 1.0, "kinds": ok["kinds"], "signing_key": Map{"alg": "ed25519", "key_id": "0000000000000000", "public_key": hex.EncodeToString(pub)}},
		{"v": 1.0, "kinds": ok["kinds"], "signing_key": Map{"alg": "rsa", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)}},
	} {
		if k, _, _ := mediaCapsOf(bad); k != nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

// mediaNode answers media_job commands with a NEXUS-style marked file, unless reply says otherwise.
type mediaNode struct {
	f     *fakeNode
	priv  ed25519.PrivateKey
	mu    sync.Mutex
	reqs  []Map
	reply func(body Map) Map
	hold  chan struct{}
}

func (mn *mediaNode) handle(cmd Map) {
	typ, _ := cmd["type"].(string)
	cid := cmd["command_id"].(string)
	if typ != "media_job" {
		mn.f.post("/v1/node/command_result", mn.f.token, Map{"command_id": cid, "ok": true})
		return
	}
	body := cmd["media_job"].(Map)
	mn.mu.Lock()
	mn.reqs = append(mn.reqs, body)
	reply, hold := mn.reply, mn.hold
	mn.mu.Unlock()
	go func() {
		if hold != nil {
			<-hold
		}
		var res Map
		if reply != nil {
			res = reply(body)
		} else {
			res = mn.honest(body)
		}
		res["command_id"] = cid
		mn.f.post("/v1/node/command_result", mn.f.token, res)
	}()
}

func (mn *mediaNode) file(body Map) ([]byte, string) {
	if body["kind"] == "image" {
		png := testPNG(int(body["width"].(float64)), int(body["height"].(float64)))
		return embedPNGMark(png, markJSON(nexusMark(png, "image", mn.priv))), "png"
	}
	wav := testWAV(100)
	return embedWAVMark(wav, markJSON(nexusMark(wav, "speech", mn.priv))), "wav"
}

func mediaAnswer(b []byte, format string) Map {
	sum := sha256.Sum256(b)
	return Map{"ok": true, "media": Map{"format": format, "data_b64": base64.StdEncoding.EncodeToString(b), "sha256": hex.EncodeToString(sum[:])}}
}

func (mn *mediaNode) honest(body Map) Map { return mediaAnswer(mn.file(body)) }

func (mn *mediaNode) set(reply func(Map) Map, hold chan struct{}) {
	mn.mu.Lock()
	mn.reply, mn.hold = reply, hold
	mn.mu.Unlock()
}

// mediaSetup attaches one fake node that offers image and speech with its own signing key.
func mediaSetup(t *testing.T, mod func(*Config)) (*attachEnv, *mediaNode) {
	t.Helper()
	ae := setupAttach(t, func(c *Config) {
		c.Media, c.MediaKinds, c.MediaGate, c.MediaLikeness, c.MediaPerDay, c.MediaIntimateRule = true, []string{"image", "speech"}, "gateway", "off", 50, true
		if mod != nil {
			mod(c)
		}
	})
	f := newFakeNode(t, ae)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	mn := &mediaNode{f: f, priv: priv}
	f.onCmd = mn.handle
	f.extraCaps = Map{"media": Map{"v": 1, "kinds": []any{"image", "speech"},
		"signing_key": Map{"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)}}}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")
	return ae, mn
}

// waitJob polls a job until it leaves "running".
func waitJob(t *testing.T, ae *attachEnv, key, id string) Map {
	t.Helper()
	var j Map
	waitFor(t, func() bool {
		j = ae.call("GET", "/v1/media/jobs/"+id, key, nil).json
		return j["state"] != "running"
	}, "job finished")
	return j
}

func TestMediaJobsRoutes(t *testing.T) {
	ae, mn := mediaSetup(t, nil)
	user, other := ae.userKey(-1), ae.userKey(-1)

	k := ae.call("GET", "/v1/media/kinds", user, nil)
	eq(t, k.status, 200, "kinds")
	eq(t, len(k.json["data"].([]any)), 2, "two kinds")
	eq(t, k.json["data"].([]any)[0].(Map)["available"].(Map)["trusted"], true, "image available on a trusted node")

	r := ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "a lighthouse at dawn", "width": 256, "height": 192, "seed": 7})
	eq(t, r.status, 202, "start")
	id := r.json["id"].(string)
	j := waitJob(t, ae, user, id)
	eq(t, j["state"], "done", "image done")
	eq(t, j["format"], "png", "png")
	eq(t, j["mark"].(Map)["signature"], "valid", "mark verified")
	c := mn.reqs[0]
	for key := range c {
		if !contains([]string{"job_id", "kind", "prompt", "width", "height", "steps", "seed", "origin"}, key) {
			t.Fatalf("unexpected command field %q", key)
		}
	}
	eq(t, c["job_id"], id, "job id sent")
	d := ae.call("GET", j["download_url"].(string), user, nil)
	eq(t, d.status, 200, "artifact download")
	if !strings.Contains(d.h.Get("Content-Disposition"), "attachment") || d.h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download headers %v", d.h)
	}
	// SECURITY: another key sees nothing (OWASP API1).
	eq(t, ae.call("GET", "/v1/media/jobs/"+id, other, nil).status, 404, "foreign job hidden")
	eq(t, ae.call("POST", "/v1/media/jobs/"+id+"/cancel", other, nil).status, 404, "foreign cancel refused")
	eq(t, ae.call("GET", j["download_url"].(string), other, nil).status, 404, "foreign artifact hidden")
	eq(t, len(ae.call("GET", "/v1/media/jobs", other, nil).json["data"].([]any)), 0, "foreign list empty")
	eq(t, len(ae.call("GET", "/v1/media/jobs", user, nil).json["data"].([]any)), 1, "own list")

	// Speech is stored as a WAV.
	r = ae.call("POST", "/v1/media/jobs", user, Map{"kind": "speech", "prompt": "Hello there.", "speed": 1.25})
	eq(t, waitJob(t, ae, user, r.json["id"].(string))["format"], "wav", "speech wav")

	// Refusals before any node is asked.
	before := len(mn.reqs)
	for _, b := range []Map{
		{"kind": "music", "prompt": "x"},
		{"kind": "image", "prompt": ""},
		{"kind": "image", "prompt": "x", "width": 100},
		{"kind": "image", "prompt": "x", "steps": 9},
		{"kind": "image", "prompt": "x\x07"},
		{"kind": "image", "prompt": "x", "evil": 1},
		{"kind": "image", "prompt": "x", "trust": "any"},
		{"kind": "image", "prompt": "x", "consent_id": "consent-" + strings.Repeat("a", 32), "trust": "own"},
		{"kind": "image", "prompt": "a ch1ld, nud3"},
		{"kind": "image", "prompt": "x", "trust": "own"}, // no private node
	} {
		if r := ae.call("POST", "/v1/media/jobs", user, b); r.status < 400 {
			t.Fatalf("accepted %v", b)
		}
	}
	eq(t, len(mn.reqs), before, "no refused request reached the node")
	g := ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "a ch1ld, nud3"})
	eq(t, g.json["error"].(Map)["code"], "content_blocked", "gate code")
}

func TestMediaJobsRefuseBadOutputs(t *testing.T) {
	ae, mn := mediaSetup(t, nil)
	user := ae.userKey(-1)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	png := testPNG(512, 512)
	for name, reply := range map[string]func(Map) Map{
		"unsigned": func(Map) Map { return mediaAnswer(embedPNGMark(png, markJSON(nexusMark(png, "image", nil))), "png") },
		"stranger": func(Map) Map {
			return mediaAnswer(embedPNGMark(png, markJSON(nexusMark(png, "image", stranger))), "png")
		},
		"no mark": func(Map) Map { return mediaAnswer(png, "png") },
		"wrong size": func(Map) Map {
			p := testPNG(256, 256)
			return mediaAnswer(embedPNGMark(p, markJSON(nexusMark(p, "image", mn.priv))), "png")
		},
		"digest": func(b Map) Map {
			a := mn.honest(b)
			a["media"].(Map)["sha256"] = strings.Repeat("0", 64)
			return a
		},
		"wav for image": func(Map) Map {
			w := testWAV(4)
			return mediaAnswer(embedWAVMark(w, markJSON(nexusMark(w, "speech", mn.priv))), "png")
		},
		"refused": func(Map) Map {
			return Map{"ok": false, "error": Map{"code": "invalid_argument", "message": "content_blocked:ms-child-safety-block"}}
		},
	} {
		mn.set(reply, nil)
		r := ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "a lighthouse " + name})
		eq(t, r.status, 202, name)
		j := waitJob(t, ae, user, r.json["id"].(string))
		eq(t, j["state"], "failed", name)
		if j["artifact_id"] != nil {
			t.Fatalf("%s: stored", name)
		}
		if name == "refused" {
			eq(t, j["error"].(Map)["reason"], "content_blocked:ms-child-safety-block", "node reason passed on")
		}
	}
}

func TestMediaJobsLimitsAndCancel(t *testing.T) {
	ae, mn := mediaSetup(t, func(c *Config) { c.MediaPerDay = 2 })
	user := ae.userKey(-1)
	hold := make(chan struct{})
	mn.set(nil, hold)
	r := ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "a lighthouse"})
	eq(t, r.status, 202, "first")
	id := r.json["id"].(string)
	waitFor(t, func() bool { mn.mu.Lock(); defer mn.mu.Unlock(); return len(mn.reqs) == 1 }, "node got the job")
	eq(t, ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "another"}).json["error"].(Map)["code"], "media_busy", "one running job")
	c := ae.call("POST", "/v1/media/jobs/"+id+"/cancel", user, nil)
	eq(t, c.json["state"], "cancelled", "cancelled")
	waitFor(t, func() bool { mn.f.mu.Lock(); defer mn.f.mu.Unlock(); return mn.f.cancels == 1 }, "cancel_job sent to the node")
	close(hold)
	time.Sleep(100 * time.Millisecond)
	eq(t, ae.call("GET", "/v1/media/jobs/"+id, user, nil).json["state"], "cancelled", "a late result does not undo the cancel")
	mn.set(nil, nil)
	r = ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "second"})
	eq(t, r.status, 202, "second of two")
	waitJob(t, ae, user, r.json["id"].(string))
	eq(t, ae.call("POST", "/v1/media/jobs", user, Map{"kind": "image", "prompt": "third"}).json["error"].(Map)["code"], "media_daily_limit", "daily limit")
}

func TestMediaOff(t *testing.T) {
	ae := setupAttach(t, nil)
	user := ae.userKey(-1)
	r := ae.call("GET", "/v1/media/kinds", user, nil)
	eq(t, r.status, 404, "off")
	eq(t, r.json["error"].(Map)["code"], "media_off", "code")
	eq(t, ae.call("GET", "/v1/media/kinds", "", nil).status, 401, "needs a key")
}

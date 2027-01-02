// media_video_test.go — video jobs (DSV-52): the GIF mark check, the request ranges and one job through a fake node.
//
// Security under test: a clip is stored only with a signed NEXUS mark over exactly its bytes and at the size asked
// for (CWE-345, CWE-347); the ranges are refused before any node is asked (CWE-20, CWE-400).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// testGIF is a one-pixel-data GIF of w x h with a two-colour table (the pixels are not decoded by the gateway).
func testGIF(w, h int) []byte {
	out := []byte("GIF89a")
	out = binary.LittleEndian.AppendUint16(out, uint16(w))
	out = binary.LittleEndian.AppendUint16(out, uint16(h))
	out = append(out, 0x80, 0, 0, 0, 0, 0, 255, 255, 255)                         // packed, background, aspect, 2 colours
	out = append(out, 0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3b) // one image and the trailer
	return out
}

// embedGIFMark writes the mark and its comment after the colour table, as NEXUS's embed_gif does.
func embedGIFMark(gif, mark []byte) []byte {
	const at = 19
	ext := []byte(mediaGIFApp)
	push := func(data []byte) {
		for len(data) > 0 {
			n := min(len(data), 255)
			ext = append(append(ext, byte(n)), data[:n]...)
			data = data[n:]
		}
		ext = append(ext, 0)
	}
	push(mark)
	ext = append(ext, 0x21, 0xfe)
	push([]byte("AI-generated video (EU AI Act Art. 50 mark)"))
	return append(append(append([]byte{}, gif[:at]...), ext...), gif[at:]...)
}

func TestMediaVideoMark(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	gif := testGIF(256, 192)
	good := embedGIFMark(gif, markJSON(nexusMark(gif, "video", priv)))
	if _, err := checkMediaOutput(good, "gif", pub); err != nil {
		t.Fatalf("a NEXUS-marked GIF must pass: %v", err)
	}
	if w, h := gifSize(good); w != 256 || h != 192 {
		t.Fatalf("size %dx%d", w, h)
	}
	changed := bytes.Clone(good)
	changed[len(changed)-3] ^= 1
	truncated := good[:19+len(mediaGIFApp)+4]
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"no mark":      {gif, errMediaNoMark},
		"unsigned":     {embedGIFMark(gif, markJSON(nexusMark(gif, "video", nil))), errMediaUnsigned},
		"changed":      {changed, errMediaBadDigest},
		"cut":          {truncated, errMediaFormat},
		"not a gif":    {testPNG(64, 64), errMediaFormat},
		"mark no note": {append(append([]byte{}, gif[:19]...), append([]byte(mediaGIFApp+"\x01{\x00"), gif[19:]...)...), errMediaBadMark},
	} {
		if _, err := checkMediaOutput(c.b, "gif", pub); err != c.want {
			t.Fatalf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestMediaVideoJob(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Media, c.MediaKinds, c.MediaGate, c.MediaLikeness, c.MediaPerDay, c.MediaIntimateRule = true, []string{"video"}, "gateway", "off", 50, true
	})
	f := newFakeNode(t, ae)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	mn := &mediaNode{f: f, priv: priv}
	mn.reply = func(b Map) Map {
		gif := testGIF(int(b["width"].(float64)), int(b["height"].(float64)))
		return mediaAnswer(embedGIFMark(gif, markJSON(nexusMark(gif, "video", priv))), "gif")
	}
	f.onCmd = mn.handle
	f.extraCaps = Map{"media": Map{"v": 1, "kinds": []any{"video"},
		"signing_key": Map{"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)}}}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")
	user := ae.userKey(-1)

	for _, b := range []Map{
		{"kind": "video", "prompt": "x", "frames": 17},
		{"kind": "video", "prompt": "x", "frames": 1},
		{"kind": "video", "prompt": "x", "steps": 3},
		{"kind": "video", "prompt": "x", "fps": 30},
		{"kind": "video", "prompt": "x", "width": 576},
		{"kind": "video", "prompt": "x", "width": 512, "height": 512, "frames": 8}, // over the latent bound
		{"kind": "video", "prompt": "x", "duration_s": 99},
	} {
		if r := ae.call("POST", "/v1/media/jobs", user, b); r.status < 400 {
			t.Fatalf("accepted %v", b)
		}
	}
	eq(t, len(mn.reqs), 0, "no refused request reached the node")

	r := ae.call("POST", "/v1/media/jobs", user, Map{"kind": "video", "prompt": "a kite over a beach", "steps": 20})
	eq(t, r.status, 202, "start")
	j := waitJob(t, ae, user, r.json["id"].(string))
	eq(t, j["state"], "done", "video done")
	eq(t, j["format"], "gif", "gif")
	eq(t, j["width"], 256.0, "default side")
	c := mn.reqs[0]
	eq(t, c["frames"], 8.0, "default frames")
	eq(t, c["fps"], 4.0, "default fps")
	eq(t, c["steps"], 20.0, "steps sent")
	eq(t, ae.call("GET", j["download_url"].(string), user, nil).status, 200, "clip download")
}

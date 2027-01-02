package node

// media_flow_job_test.go -- tool jobs (kind "flow") against a fake NEXUS runtime.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func editedWAV(priv ed25519.PrivateKey) []byte {
	wav := testWAV(60)
	sum := sha256.Sum256(wav)
	m := &editMark{Schema: editMarkSchema, Edited: true, Media: "sound", Generator: "nexus-engine test",
		Actions: []string{"sound.speed"}, Models: []string{}, Sources: []string{strings.Repeat("a", 64)},
		CreatedUTC: "2026-12-26T00:00:00Z", PayloadSHA256: hex.EncodeToString(sum[:])}
	pub := priv.Public().(ed25519.PublicKey)
	m.Signature = &mediaMarkSig{Alg: "ed25519", KeyID: mediaKeyID(pub), PublicKey: hex.EncodeToString(pub),
		Sig: hex.EncodeToString(ed25519.Sign(priv, canonicalEditMark(m)))}
	body, _ := json.Marshal(m)
	out := append([]byte(nil), wav...)
	out = append(out, editWAVChunk...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, body...)
	if len(body)%2 == 1 {
		out = append(out, 0)
	}
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(out)-8))
	return out
}

func flowCmd(id, job, tool string, set map[string]any) map[string]any {
	return cmd(id, "media_job", map[string]any{"job_id": job, "kind": "flow", "origin": "public",
		"inputs": map[string]any{"a": base64.StdEncoding.EncodeToString(testWAV(20))},
		"flow": map[string]any{"format": mediaFlowFormat, "inputs": map[string]any{"a": "sound"}, "outputs": []any{"s"},
			"steps": []any{map[string]any{"id": "s", "tool": tool, "in": map[string]any{"sound": "input.a"}, "set": set}}}})
}

func TestNodeMediaFlow(t *testing.T) {
	old := MediaFlowPoll
	MediaFlowPoll = 5 * time.Millisecond
	defer func() { MediaFlowPoll = old }()
	gw, n, f := mediaNode(t, "flow")
	wire := n.Ol.mediaWire()
	if got := strings.Join(wire["tools"].([]string), ","); got != "sound.speed,speech.say" {
		t.Fatalf("ready tools %q", got) // unready, unknown and unchecked-picture tools are left out
	}
	if len(wire["kinds"].([]string)) != 0 {
		t.Fatalf("flow must not go out as a kind: %v", wire["kinds"])
	}
	job := func(i int) string { return "mj_000000000000000" + string(rune('0'+i)) }
	set := func(state string, results ...any) {
		f.mu.Lock()
		f.flowState, f.flowResults = state, results
		f.mu.Unlock()
	}
	b64 := base64.StdEncoding.EncodeToString
	set("done", map[string]any{"name": "s", "data_base64": b64(editedWAV(f.priv))},
		map[string]any{"name": "cut.words", "value": "hello"})
	r := runMedia(t, gw, n, flowCmd("c1", job(1), "sound.speed", map[string]any{"speed": 2}))
	if r["ok"] != true {
		t.Fatalf("flow failed: %v", r)
	}
	res := r["media_flow"].(map[string]any)["results"].([]any)
	if len(res) != 2 || res[0].(map[string]any)["format"] != "wav" || res[1].(map[string]any)["format"] != "txt" {
		t.Fatalf("results %v", res)
	}
	for _, b := range f.seen() {
		if b["_path"] == "/v1/nexus/media/flow/run" && (b["keep"] != false || b["inputs"].(map[string]any)["a"].(map[string]any)["inline"] == "") {
			t.Fatal("files must go inline and not be kept")
		}
	}
	refused := func(i int, c map[string]any, want string) {
		t.Helper()
		r := runMedia(t, gw, n, c)
		e, _ := r["error"].(map[string]any)
		if r["ok"] == true || e["message"] != want {
			t.Fatalf("case %d: want %s, got %v", i, want, r)
		}
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	set("done", map[string]any{"name": "s", "data_base64": b64(testWAV(60))})
	refused(2, flowCmd("c2", job(2), "sound.speed", nil), "output_refused")
	set("done", map[string]any{"name": "s", "data_base64": b64(editedWAV(other))})
	refused(3, flowCmd("c3", job(3), "sound.speed", nil), "output_refused")
	set("failed")
	refused(4, flowCmd("c4", job(4), "sound.speed", nil), "flow_failed")
	refused(5, flowCmd("c5", job(5), "speech.dub", nil), "media_tool_missing")
	refused(6, flowCmd("c6", job(6), "speech.say", map[string]any{"text": "a nude 12 year old"}), mediaRuleChildSafety)
}

// A cancelled tool job stops the runtime's job too.
func TestNodeMediaFlowCancel(t *testing.T) {
	old := MediaFlowPoll
	MediaFlowPoll = 5 * time.Millisecond
	defer func() { MediaFlowPoll = old }()
	gw, n, f := mediaNode(t, "flow")
	f.mu.Lock()
	f.flowState = "running"
	f.mu.Unlock()
	gw.Send(flowCmd("c1", "mj_0000000000000001", "sound.speed", nil), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool {
		for _, b := range f.seen() {
			if b["_path"] == "/v1/nexus/media/flow/run" {
				return true
			}
		}
		return false
	})
	gw.Send(cmd("c2", "cancel_job", map[string]any{"job_id": "mj_0000000000000001"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("c1") != nil })
	if e, _ := gw.Result("c1")["error"].(map[string]any); e["code"] != "cancelled" {
		t.Fatalf("result %v", gw.Result("c1"))
	}
	waitFor(t, func() bool {
		for _, b := range f.seen() {
			if b["_path"] == "/v1/nexus/media/flow/cancel" && b["job"] == "flow_00000000000000000000000000000000" {
				return true
			}
		}
		return false
	})
}

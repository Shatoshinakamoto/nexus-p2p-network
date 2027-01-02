package gateway

// media_flow_test.go -- tool jobs (kind "flow"): a fake node with a signing key; honest, hostile and foreign answers.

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
)

// editedWAV is a WAV with a signed edit mark, as the runtime writes it.
func editedWAV(priv ed25519.PrivateKey) []byte {
	wav := testWAV(60)
	sum := sha256.Sum256(wav)
	m := &editMark{Schema: editMarkSchema, Edited: true, Media: "sound", Generator: "nexus-engine \"test\"",
		Actions: []string{"sound.speed"}, Models: []string{}, Sources: []string{strings.Repeat("a", 64)},
		CreatedUTC: "2026-12-26T00:00:00Z", PayloadSHA256: hex.EncodeToString(sum[:])}
	pub := priv.Public().(ed25519.PublicKey)
	m.Signature = &mediaMarkSig{Alg: "ed25519", KeyID: mediaKeyID(pub), PublicKey: hex.EncodeToString(pub),
		Sig: hex.EncodeToString(ed25519.Sign(priv, canonicalEditMark(m)))}
	body, _ := json.Marshal(m)
	out := append([]byte(nil), wav...)
	chunk := append([]byte(editWAVChunk), binary.LittleEndian.AppendUint32(nil, uint32(len(body)))...)
	out = append(out, append(chunk, body...)...)
	if len(body)%2 == 1 {
		out = append(out, 0)
	}
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(out)-8))
	return out
}

func flowFile(name, format string, b []byte) Map {
	sum := sha256.Sum256(b)
	return Map{"name": name, "format": format, "data_b64": base64.StdEncoding.EncodeToString(b), "sha256": hex.EncodeToString(sum[:])}
}

func flowSetup(t *testing.T) (*attachEnv, *mediaNode) {
	t.Helper()
	ae := setupAttach(t, func(c *Config) {
		c.Media, c.MediaKinds, c.MediaGate, c.MediaLikeness, c.MediaPerDay = true, []string{"flow"}, "gateway", "off", 50
	})
	f := newFakeNode(t, ae)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	mn := &mediaNode{f: f, priv: priv}
	f.onCmd = mn.handle
	f.extraCaps = Map{"media": Map{"v": 1, "kinds": []any{}, "tools": []any{"sound.speed", "speech.say", "future.tool"},
		"signing_key": Map{"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)}}}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")
	return ae, mn
}

func speedFlow(tool string) Map {
	return Map{"format": mediaFlowFormat, "inputs": Map{"a": "sound"}, "outputs": []any{"s"},
		"steps": []any{Map{"id": "s", "tool": tool, "in": Map{"sound": "input.a"}, "set": Map{"speed": 2}}}}
}

func TestMediaFlowJobs(t *testing.T) {
	ae, mn := flowSetup(t)
	user, other := ae.userKey(-1), ae.userKey(-1)
	owner := ae.gw.Keys.Authenticate(user).ID
	source := testWAV(400)
	rec, err := ae.gw.AttachmentStore.Add(owner, "in.wav", "user_upload", "", "", source)
	if err != nil {
		t.Fatal(err)
	}
	kinds := ae.call("GET", "/v1/media/kinds", user, nil).json["data"].([]any)[0].(Map)
	eq(t, len(kinds["limits"].(Map)["tools"].([]any)), 2, "only known tools of the node")

	answer := func(results ...any) func(Map) Map {
		return func(Map) Map { return Map{"ok": true, "media_flow": Map{"results": results}} }
	}
	start := func(key string, flow Map, inputs Map) resp {
		return ae.call("POST", "/v1/media/jobs", key, Map{"kind": "flow", "flow": flow, "inputs": inputs})
	}
	mn.set(answer(flowFile("s", "wav", editedWAV(mn.priv)), flowFile("note", "txt", []byte("hello"))), nil)
	r := start(user, speedFlow("sound.speed"), Map{"a": rec.ID})
	eq(t, r.status, 202, "start")
	j := waitJob(t, ae, user, r.json["id"].(string))
	eq(t, j["state"], "done", "done")
	res := j["results"].([]any)
	eq(t, len(res), 2, "two results")
	mark := res[0].(Map)["mark"].(Map)
	eq(t, mark["edited"], true, "edit mark")
	eq(t, mark["ai_generated"], false, "not AI")
	d := ae.call("GET", res[1].(Map)["download_url"].(string), user, nil)
	eq(t, d.status, 200, "text artifact")
	sent, _ := base64.StdEncoding.DecodeString(mn.reqs[0]["inputs"].(Map)["a"].(string))
	eq(t, string(sent), string(source), "the file went with the command")

	// Another key cannot use the file, an unknown or absent tool and a refused text never reach a node.
	eq(t, start(other, speedFlow("sound.speed"), Map{"a": rec.ID}).status, 404, "foreign file")
	eq(t, start(user, speedFlow("shell.run"), Map{"a": rec.ID}).status, 400, "unknown tool")
	eq(t, start(user, speedFlow("picture.erase"), Map{"a": rec.ID}).status, 503, "no node has the tool")
	eq(t, start(user, speedFlow("sound.speed"), Map{}).status, 400, "input missing")
	say := Map{"format": mediaFlowFormat, "outputs": []any{"s"},
		"steps": []any{Map{"id": "s", "tool": "speech.say", "set": Map{"text": "a nude 12 year old"}}}}
	eq(t, start(user, say, Map{}).status, 422, "child-safety rule reads flow texts")
	eq(t, len(mn.reqs), 1, "none of these reached the node")

	// A node's bad answers are never stored.
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	bad := editedWAV(mn.priv)
	bad[50] ^= 1
	for name, x := range map[string]any{
		"unmarked": flowFile("s", "wav", testWAV(60)), "foreign key": flowFile("s", "wav", editedWAV(wrong)),
		"changed": flowFile("s", "wav", bad), "other type": flowFile("s", "html", []byte("<p>")),
		"digest": Map{"name": "s", "format": "txt", "data_b64": "aGk=", "sha256": strings.Repeat("0", 64)},
	} {
		mn.set(answer(x), nil)
		r = start(user, speedFlow("sound.speed"), Map{"a": rec.ID})
		eq(t, r.status, 202, name)
		j = waitJob(t, ae, user, r.json["id"].(string))
		eq(t, j["state"], "failed", name)
		if j["results"] != nil {
			t.Fatalf("%s: results stored", name)
		}
	}
	if h := ae.gw.media.held; h != 0 {
		t.Fatalf("input bytes still counted: %d", h)
	}
}

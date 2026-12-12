// embodied_body_test.go — end-to-end tests of "one owner, one body" (embodied_body.go + node embodiedhands/body.go,
// ENW-9): the owner's PC signals "build.finished" and the owner's phone gets it through its local rule; a stranger
// advertising the phone's node key cannot pull (proof of node key, CWE-287); a node outside the cert gets nothing and
// cannot send (NIST AC-3); a replayed signal is refused (CWE-294); nothing is listed publicly.
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

func bodyNode(t *testing.T, e *env, key string, priv ed25519.PrivateKey, cert embodiedbody.Signed, got *[]embodiedbody.Signal) *embodiedhands.Provider {
	t.Helper()
	node := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	p := &embodiedhands.Provider{Gateway: e.srv.URL, Key: key, AllowHTTP: true,
		Advert: embodiedhands.Advert{NodeKey: node, OS: "linux", Capabilities: []string{"desktop.app"}, Apps: []string{"notepad"}, Sandboxes: []string{"vm"}},
		Policy: embodiedscope0(node),
		Body:   &embodiedhands.Body{Cert: cert, Key: priv, OnSignal: func(s embodiedbody.Signal) { *got = append(*got, s) }}}
	if err := p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBodySignalsE2E(t *testing.T) {
	e := handsEnv(t)
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	_, pcK, _ := ed25519.GenerateKey(rand.Reader)
	_, phoneK, _ := ed25519.GenerateKey(rand.Reader)
	_, outK, _ := ed25519.GenerateKey(rand.Reader)
	hexOf := func(k ed25519.PrivateKey) string { return hex.EncodeToString(k.Public().(ed25519.PublicKey)) }
	cert, err := embodiedbody.SignCert([]string{hexOf(pcK), hexOf(phoneK)}, time.Now(), time.Now().Add(24*time.Hour), owner)
	if err != nil {
		t.Fatal(err)
	}
	var pcGot, phoneGot, outGot []embodiedbody.Signal
	ownerKeyA, ownerKeyB := e.userKey(-1), e.userKey(-1) // the owner may use different gateway keys per device
	pc := bodyNode(t, e, ownerKeyA, pcK, cert, &pcGot)
	phone := bodyNode(t, e, ownerKeyB, phoneK, cert, &phoneGot)
	// An outsider with its own cert listing itself and the phone: it may sign that, but the phone's owner did not.
	outCert, _ := embodiedbody.SignCert([]string{hexOf(outK), hexOf(phoneK)}, time.Now(), time.Now().Add(time.Hour), outK)
	out := bodyNode(t, e, e.userKey(-1), outK, outCert, &outGot)
	ref := strings.Repeat("e", 64)
	if err := pc.SendSignal(context.Background(), "build.finished", ref); err != nil {
		t.Fatal(err)
	}
	if n, err := phone.PullSignals(context.Background()); err != nil || n != 1 || phoneGot[0].Event != "build.finished" || phoneGot[0].Ref != ref {
		t.Fatalf("phone pull: n=%d err=%v got=%v", n, err, phoneGot)
	}
	if n, _ := pc.PullSignals(context.Background()); n != 0 {
		t.Fatal("the sender must not get its own signal")
	}
	if n, _ := out.PullSignals(context.Background()); n != 0 {
		t.Fatal("a node outside the cert must get nothing")
	}
	// The outsider can sign its own cert that lists the phone and queue a signal for it; the phone drops it because
	// the cert is not signed by the phone's owner (CWE-345).
	_ = out.SendSignal(context.Background(), "door.unlock", "")
	phoneGot = nil
	if n, _ := phone.PullSignals(context.Background()); n != 0 || len(phoneGot) != 0 {
		t.Fatalf("foreign body signal delivered: n=%d %v", n, phoneGot)
	}
	// A stranger who registers the phone's node key under its own gateway key cannot pull: no node key.
	stranger := e.userKey(-1)
	r := e.call("POST", "/v1/embodied/hands", stranger, Map{"node_key": hexOf(phoneK), "os": "linux", "capabilities": []string{"desktop.app"},
		"apps": []string{"notepad"}, "sandboxes": []string{"vm"}})
	hp := r.json["id"].(string)
	_, fakeK, _ := ed25519.GenerateKey(rand.Reader)
	ts, sig := embodiedbody.PullProof(hp, time.Now(), fakeK)
	if p := e.call("POST", "/v1/embodied/hands/"+hp+"/signals", stranger, Map{"ts": ts, "sig": sig, "owner": hexOf(owner)}); p.status != 401 {
		t.Fatalf("pull without the node key: want 401, got %d", p.status)
	}
	// Replays are refused; the cert must be the owner's and the sender must be in it.
	nonce := strings.Repeat("12", 16)
	ss, _ := embodiedbody.SignSignal(hexOf(owner), "backup.done", "", nonce, time.Now(), pcK)
	body := Map{"cert": Map{"text": cert.Text, "sig": cert.Sig}, "signal": Map{"text": ss.Text, "sig": ss.Sig}}
	if a := e.call("POST", "/v1/embodied/body/signals", ownerKeyA, body); a.status != 200 {
		t.Fatalf("send: %d %s", a.status, a.text)
	}
	if a := e.call("POST", "/v1/embodied/body/signals", ownerKeyA, body); a.status != 409 {
		t.Fatalf("replay: want 409, got %d", a.status)
	}
	so, _ := embodiedbody.SignSignal(hexOf(owner), "backup.done", "", strings.Repeat("34", 16), time.Now(), outK)
	if a := e.call("POST", "/v1/embodied/body/signals", stranger, Map{"cert": Map{"text": cert.Text, "sig": cert.Sig},
		"signal": Map{"text": so.Text, "sig": so.Sig}}); a.status != 400 {
		t.Fatalf("outsider sending into the body: want 400, got %d", a.status)
	}
	// Nothing about bodies is listed publicly.
	if d := e.call("GET", "/v1/embodied/bodies", stranger, nil); strings.Contains(d.text, hexOf(owner)) {
		t.Fatal("body owner leaked in the directory")
	}
}

func embodiedscope0(node string) embodiedscope.Policy { return embodiedscope.Policy{Node: node} }

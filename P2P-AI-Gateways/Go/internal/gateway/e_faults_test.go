package gateway

// e_faults_test.go -- regression tests for the second list of faults of 2026-12-26: licence rules outside chats, the
// limits of a workflow step, addresses in a provider's offer, the settings check and small answers.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A licence rule of the key holds for media jobs: a media node names no model, so its licence is unknown (CWE-863).
func TestMediaJobKeepsTheLicenceRule(t *testing.T) {
	ae, mn := mediaSetup(t, nil)
	start := func(rule Map) resp {
		t.Helper()
		made := mustStatus(t, ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "k", "licence": rule}), 201, "key")
		return ae.call("POST", "/v1/media/jobs", made.json["key"].(string), Map{"kind": "image", "prompt": "a lighthouse", "width": 256, "height": 192})
	}
	mustStatus(t, start(Map{"accepted": []string{"mit"}, "unknown": "stop"}), 503, "unknown licence")
	if len(mn.reqs) != 0 {
		t.Fatal("the refused job reached the node")
	}
	mustStatus(t, start(Map{"accepted": []string{"mit"}, "unknown": "allow-this-request"}), 202, "unknown licences allowed")
}

// The project's licence rule reaches the model call of a mission through the context, and only there.
func TestProjectLicenceTravelsInTheContext(t *testing.T) {
	e := missionEnv(t, nil)
	e.addNode("a", 24, nil) // serves "m", whose licence nobody declared
	owner, _ := projectKey(t, e)
	k := e.gw.Keys.Authenticate(owner)
	msgs := []Map{{"role": "user", "content": "hi"}}
	if _, _, err := e.gw.askMissionModel(context.Background(), k, TrustPublic, "m", msgs); err != nil {
		t.Fatalf("without a rule: %v", err)
	}
	rule := parsedLicencePolicy{Active: true, HasAcceptedFilter: true, Accepted: []string{"mit"}, UnknownSet: true}
	ctx := context.WithValue(context.Background(), licenceCtxKey{}, rule)
	if _, _, err := e.gw.askMissionModel(ctx, k, TrustPublic, "m", msgs); err == nil || !strings.HasPrefix(err.code, "licence_") {
		t.Fatalf("with a rule: %+v", err)
	}
	if ctx, err := e.gw.withProjectLicence(context.Background(), nil); err != nil || licenceFrom(ctx).Active {
		t.Fatalf("no project: %+v", err)
	}
}

// A workflow step counts toward the key's usage, and half a request is refused before a worker sees it.
func TestWorkflowStepIsCountedAndComplete(t *testing.T) {
	ae, _, _, cmds := wfDispatchEnv(t, true)
	k := ae.userKey(-1)
	id := wfKeyID(t, ae, k)
	for _, missing := range []string{"model", "prompt"} {
		b := validDispatchBody(id, "a.json")
		delete(b, missing)
		mustStatus(t, ae.call("POST", "/v1/workflows/dispatch", k, b), 400, "without "+missing)
	}
	if n := len(cmds()); n != 0 {
		t.Fatalf("%d refused steps reached the worker", n)
	}
	mustStatus(t, ae.call("POST", "/v1/workflows/dispatch", k, validDispatchBody(id, "a.json")), 202, "dispatch")
	waitFor(t, func() bool { return strings.Contains(ae.call("GET", "/v1/usage", k, nil).text, "120") }, "120 tokens counted")
	waitFor(t, func() bool { return len(cmds()) > 0 }, "the worker's command")
}

func TestProviderAddressesArePublicOnes(t *testing.T) {
	for _, u := range []string{"https://a.example.org", "https://a.example.org./x", "https://8.8.8.8", "https://100.128.0.1", "https://[2606:4700::1111]"} {
		if !isPublicProviderURL(u, false) {
			t.Errorf("refused %s", u)
		}
	}
	for _, u := range []string{"https://localhost.", "https://a.localhost", "https://127.1", "https://2130706433", "https://0x7f000001", "https://0x7f.1",
		"https://0177.0.0.1", "https://100.64.0.1", "https://[::ffff:10.0.0.1]", "https://nas", "https://nas.lan", "https://x.internal", "https://r.home.arpa", "https://a..", "https://."} {
		if isPublicProviderURL(u, false) {
			t.Errorf("accepted %s", u)
		}
	}
}

func TestProviderNoncesAreBounded(t *testing.T) {
	r := NewProviderCapacityRegistry()
	now := time.Now().Unix()
	for i := 0; i < maxCapacitySeenNonces; i++ {
		r.seenNonces["x:"+strconv.Itoa(i)] = now + 60
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ad, err := SignProviderCapacityOffer(sampleCapacityOffer(now), strings.Repeat("0a", 16), priv, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Register(ad, now); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("a full list of nonces: %v", err)
	}
	if err := r.Register(ad, now+61); err != nil {
		t.Fatalf("after the old ones expired: %v", err)
	}
}

func TestConfigCheckKnowsEverySetting(t *testing.T) {
	base := Map{"GATEWAY_ADMIN_KEY": strings.Repeat("a", 64), "GATEWAY_ENROLL_TOKEN": strings.Repeat("e", 64), "GATEWAY_SIGNING_KEY": strings.Repeat("s", 64)}
	try := func(k, v string) (Map, *apiErr) {
		env := Map{k: v}
		for bk, bv := range base {
			env[bk] = bv
		}
		return validateProposedConfig(Map{"env": env}, nil)
	}
	const hidden = "GATEWAY_WORKFLOW_DISPATCH"
	if _, described := configSchemaByKey["WORKFLOW_DISPATCH"]; described {
		t.Fatal("pick a setting that the page does not describe")
	}
	if out, e := try(hidden, "on"); e != nil || out["valid"] != true {
		t.Errorf("a real setting: %v %+v", out, e)
	}
	if out, e := try(hidden, "sideways"); e != nil || out["valid"] != false {
		t.Errorf("a wrong value of it: %v %+v", out, e)
	}
	if _, e := try("GATEWAY_NO_SUCH_THING", "1"); e == nil || e.status != 400 {
		t.Errorf("an invented setting: %+v", e)
	}
	// Settings that came later, and the ones that are read outside the parser.
	for k, v := range map[string]string{"GATEWAY_TRAIN_BOARD": "off", "GATEWAY_EMBODIED_HANDS": "off", "GATEWAY_COMPRESS_ZSTD": "off",
		"GATEWAY_UACL_POLICY_FILE": "/data/uacl.json", "GATEWAY_METRICS_TOKEN_FILE": "/run/secrets/metrics"} {
		if out, e := try(k, v); e != nil || out["valid"] != true {
			t.Errorf("%s: %v %+v", k, out, e)
		}
	}
	// SECURITY: the check reads no file, and says so instead of calling an unread secret fine (CWE-22).
	out, e := validateProposedConfig(Map{"env": Map{"GATEWAY_ADMIN_KEY_FILE": "/run/secrets/admin"}}, nil)
	if msg, _ := out["error"].(string); e != nil || out["valid"] != false || !strings.Contains(msg, "files are not read here") {
		t.Errorf("a secret from a file: %v %+v", out, e)
	}
}

// "license" at the top level was ignored without a word; the empty workspace header said nothing.
func TestSmallAnswersOfAChat(t *testing.T) {
	e := setup(t, nil)
	e.addNode("a", 24, nil)
	k := e.userKey(-1)
	r := mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"license": Map{"accepted": []string{"mit"}}})), 400, "license")
	if !strings.Contains(r.text, "licence") {
		t.Errorf("no hint: %s", r.text)
	}
	r = mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)), 200, "chat")
	if v, there := r.h["X-P2p-Workspace-Id"]; there {
		t.Errorf("empty workspace header: %q", v)
	}
}

func TestSecretFileSharedIsNoticed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes say nothing on Windows; the access list is checked there")
	}
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := secretFileShared(p); err != nil {
		t.Errorf("a private file: %v", err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if secretFileShared(p) == nil || secretFileShared(p+"-missing") == nil {
		t.Error("a shared or missing file passed")
	}
}

package gateway

// head_driver_test.go -- PRC-B-21 / PRC-C-07 tests for head_driver.go with a fake head driver: this test binary
// re-runs itself as the child (TestHeadHelperProcess), selected by a fixed argument, so no real model is needed.
// The fake speaks the P2PHEAD1 serve protocol. Modes: ok, crash (dies on the first RUN), crashstart (dies before READY).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHeadHelperProcess(t *testing.T) {
	mode := ""
	for i, a := range os.Args {
		if a == "--fake-head" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
		}
	}
	if mode == "" {
		t.Skip("helper process only")
	}
	if mode == "crashstart" {
		os.Exit(3)
	}
	fmt.Printf("P2PHEAD1 READY 0 0\n")
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var pl, pr, mt int
		if _, err := fmt.Sscanf(line, "P2PHEAD1 RUN %d %d %d", &pl, &pr, &mt); err != nil {
			os.Exit(2)
		}
		buf := make([]byte, pl+pr)
		if _, err := io.ReadFull(in, buf); err != nil {
			os.Exit(2)
		}
		switch mode {
		case "crash":
			os.Exit(3)
		case "err":
			fmt.Printf("P2PHEAD1 ERR 2 11\nplan refuse")
		case "ctxfull":
			// The C++ head's own words for a request over its --n-ctx (stage_head_main.cpp answer_err).
			d := "session failed [ResourceExhausted]: context"
			fmt.Printf("P2PHEAD1 ERR 1 %d\n%s", len(d), d)
		default:
			txt := fmt.Sprintf("echo:%d:%d", pr, mt)
			fmt.Printf("P2PHEAD1 OK %d 3 1 5\n%s", len(txt), txt)
		}
	}
}

type headTestEnv struct {
	h    *headDriver
	priv ed25519.PrivateKey
	ps   *planSigner
	now  time.Time
}

func newHeadTest(t *testing.T, mode string, maxRestarts int) *headTestEnv {
	t.Helper()
	seed := sha256.Sum256([]byte("head driver test key (TEST ONLY)"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	now := time.Unix(1_800_000_000, 0)
	ps := &planSigner{priv: priv, pub: priv.Public().(ed25519.PublicKey), gatewayID: "gw-1", now: func() time.Time { return now }}
	bin := os.Args[0]
	cfg := HeadDriverConfig{Mode: "on", Bin: bin, Allow: []string{bin}, MaxRestarts: maxRestarts, CooldownS: 60, TimeoutS: 20,
		Args: []string{"-test.run=^TestHeadHelperProcess$", "--", "--fake-head", mode}}
	if err := cfg.validate("plan.key"); err != nil {
		t.Fatalf("config: %v", err)
	}
	h := newHeadDriver(cfg, ps, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.now = func() time.Time { return now }
	t.Cleanup(h.Close)
	return &headTestEnv{h: h, priv: priv, ps: ps, now: now}
}

// plan signs a two-stage plan for model with the given ttl.
func (e *headTestEnv) plan(t *testing.T, model string, ttl int64) string {
	t.Helper()
	d := sha256.Sum256([]byte(model))
	req := &planRequest{Model: PlanModel{Name: model, Digest: hex.EncodeToString(d[:]), LayerCount: 8}, TTLSeconds: &ttl}
	for i, r := range [][2]uint32{{0, 4}, {4, 8}} {
		req.Stages = append(req.Stages, struct {
			PeerID      string `json:"peer_id"`
			DeviceIndex uint32 `json:"device_index"`
			LayerBegin  uint32 `json:"layer_begin"`
			LayerEnd    uint32 `json:"layer_end"`
		}{PeerID: fmt.Sprintf("node-%d", i), LayerBegin: r[0], LayerEnd: r[1]})
	}
	p, err := e.ps.sign(req)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(p.encode())
}

func headReq(model string, need Trust) headRequest {
	return headRequest{Model: model, Need: need, Prompt: []byte("user\t" + base64.StdEncoding.EncodeToString([]byte("hi")) + "\n"), MaxTokens: 16}
}

func codeOf(e *apiErr) string {
	if e == nil {
		return ""
	}
	return e.code
}

func TestHeadDriverServesApprovedPlan(t *testing.T) {
	e := newHeadTest(t, "ok", 2)
	if e.h.handles("m1") {
		t.Fatal("a model without plans must not be handled (normal routing)")
	}
	if _, ae := e.h.Approve(e.plan(t, "m1", 120), "private"); ae != nil {
		t.Fatalf("approve: %v", ae)
	}
	if _, ae := e.h.Approve(e.plan(t, "m1", 120), ""); ae != nil { // second plan, public level
		t.Fatalf("approve 2: %v", ae)
	}
	if !e.h.handles("m1") {
		t.Fatal("model with plans must be handled")
	}
	a, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic))
	if ae != nil || !strings.HasPrefix(a.Text, "echo:") || a.Tokens != 3 || a.PromptTokens != 5 || !a.HitEOS {
		t.Fatalf("answer %+v err %v", a, ae)
	}
	// Second request reuses the same child process and the second plan; a third finds the pool used up (single use).
	if _, ae = e.h.serve(context.Background(), headReq("m1", TrustPublic)); ae != nil {
		t.Fatalf("second: %v", ae)
	}
	if _, ae = e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "plan_unavailable" {
		t.Fatalf("plans are single use, got %v", ae)
	}
}

func TestHeadDriverRefusesBadPlans(t *testing.T) {
	e := newHeadTest(t, "ok", 2)
	good := e.plan(t, "m1", 120)
	raw, _ := base64.StdEncoding.DecodeString(good)

	// Tampered: flip a byte inside the signed part (the layer range) -> signature fails.
	tam := append([]byte(nil), raw...)
	tam[len(tam)-planSigLen-6] ^= 1
	if _, ae := e.h.Approve(base64.StdEncoding.EncodeToString(tam), ""); ae == nil || (ae.code != "plan_unsigned" && ae.code != "plan_invalid") {
		t.Fatalf("tampered plan accepted: %v", ae)
	}
	// Unsigned: a zero signature.
	uns := append([]byte(nil), raw...)
	for i := len(uns) - planSigLen; i < len(uns); i++ {
		uns[i] = 0
	}
	if _, ae := e.h.Approve(base64.StdEncoding.EncodeToString(uns), ""); codeOf(ae) != "plan_unsigned" {
		t.Fatalf("unsigned plan: %v", ae)
	}
	// Signed by another key.
	other := newHeadTest(t, "ok", 2)
	other.h.pub = ed25519.PublicKey(make([]byte, 32))
	if _, ae := other.h.Approve(good, ""); codeOf(ae) != "plan_unsigned" {
		t.Fatalf("foreign key: %v", ae)
	}
	// Garbage and non-canonical base64.
	if _, ae := e.h.Approve("!!!", ""); codeOf(ae) != "plan_invalid" {
		t.Fatalf("garbage: %v", ae)
	}
	// Expired at approval.
	exp := e.plan(t, "m1", 30)
	e.h.now = func() time.Time { return e.now.Add(time.Hour) }
	if _, ae := e.h.Approve(exp, ""); codeOf(ae) != "plan_expired" {
		t.Fatalf("expired at approval: %v", ae)
	}
	// Expires between approval and use.
	e.h.now = func() time.Time { return e.now }
	if _, ae := e.h.Approve(exp, ""); ae != nil {
		t.Fatal(ae)
	}
	e.h.now = func() time.Time { return e.now.Add(time.Hour) }
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "plan_expired" {
		t.Fatalf("expired at use: %v", ae)
	}
	// A pool entry altered after approval fails re-verification and is not used.
	e.h.now = func() time.Time { return e.now }
	e.h.mu.Lock()
	e.h.pool = map[string][]*headPlan{"m1": {{raw: tam, id: 99, trust: TrustPublic, exp: e.now.Unix() + 100}}}
	e.h.mu.Unlock()
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) == "" {
		t.Fatal("tampered pool entry was served")
	}
}

func TestHeadDriverTrustMismatch(t *testing.T) {
	e := newHeadTest(t, "ok", 2)
	if _, ae := e.h.Approve(e.plan(t, "m1", 120), "trusted"); ae != nil {
		t.Fatal(ae)
	}
	// A request needing a higher level than the plan's is refused and the plan is not consumed.
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPrivate)); codeOf(ae) != "plan_trust_mismatch" {
		t.Fatalf("want trust mismatch, got %v", ae)
	}
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustTrusted)); ae != nil {
		t.Fatalf("a level-matching request must be served: %v", ae)
	}
	if _, ae := e.h.Approve(e.plan(t, "m2", 120), "bogus"); codeOf(ae) != "invalid_request" {
		t.Fatalf("bad trust name: %v", ae)
	}
}

func TestHeadDriverCrashRestartCap(t *testing.T) {
	e := newHeadTest(t, "crash", 2)
	for i := 0; i < 5; i++ {
		if _, ae := e.h.Approve(e.plan(t, "m1", 600), ""); ae != nil {
			t.Fatal(ae)
		}
	}
	// MaxRestarts=2: the first start plus two restarts may crash, then the driver refuses without spawning.
	for i := 0; i < 3; i++ {
		if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "head_driver_crashed" {
			t.Fatalf("attempt %d: %v", i, ae)
		}
	}
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "head_driver_unavailable" {
		t.Fatalf("restart cap not enforced: %v", ae)
	}
	// After the cool-down the driver may try again (and, crashing again, is counted from zero).
	e.h.now = func() time.Time { return e.now.Add(2 * time.Minute) }
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "head_driver_crashed" {
		t.Fatalf("after cool-down: %v", ae)
	}
}

func TestHeadDriverCrashAtStart(t *testing.T) {
	e := newHeadTest(t, "crashstart", 1)
	for i := 0; i < 3; i++ {
		if _, ae := e.h.Approve(e.plan(t, "m1", 120), ""); ae != nil {
			t.Fatal(ae)
		}
	}
	for i := 0; i < 2; i++ {
		if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "head_driver_crashed" {
			t.Fatalf("attempt %d: %v", i, ae)
		}
	}
	if _, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic)); codeOf(ae) != "head_driver_unavailable" {
		t.Fatalf("cap: %v", ae)
	}
}

func TestHeadDriverErrAnswerKeepsProcess(t *testing.T) {
	e := newHeadTest(t, "err", 1)
	for i := 0; i < 2; i++ {
		if _, ae := e.h.Approve(e.plan(t, "m1", 120), ""); ae != nil {
			t.Fatal(ae)
		}
	}
	for i := 0; i < 2; i++ {
		ae := func() *apiErr { _, x := e.h.serve(context.Background(), headReq("m1", TrustPublic)); return x }()
		if codeOf(ae) != "head_driver_error" || strings.Contains(ae.msg, "refuse") {
			t.Fatalf("ERR must map to a generic error without head text: %v", ae)
		}
	}
	if e.h.crashes != 0 {
		t.Fatal("a refused request is not a crash")
	}
}

// TestHeadDriverContextFullIs400 (PC run 2026-12-12, PRC-C-11b note): a request over the head's context answers
// 400 context_length_exceeded naming the operator's --n-ctx, not a plain 502; the head is not restarted.
func TestHeadDriverContextFullIs400(t *testing.T) {
	e := newHeadTest(t, "ctxfull", 1)
	if _, ae := e.h.Approve(e.plan(t, "m1", 120), ""); ae != nil {
		t.Fatal(ae)
	}
	_, ae := e.h.serve(context.Background(), headReq("m1", TrustPublic))
	if ae == nil || ae.status != 400 || ae.code != "context_length_exceeded" {
		t.Fatalf("context overflow = %+v, want 400 context_length_exceeded", ae)
	}
	if !strings.Contains(ae.msg, "(512 tokens)") || strings.Contains(ae.msg, "ResourceExhausted") {
		t.Fatalf("message must name the default limit and no head text: %q", ae.msg)
	}
	if e.h.crashes != 0 {
		t.Fatal("a context refusal is not a crash")
	}
	eq(t, headNCtx([]string{"--mode", "serve", "--n-ctx", "2048"}), 2048, "separate value")
	eq(t, headNCtx([]string{"--n-ctx=4096"}), 4096, "joined value")
	eq(t, headNCtx([]string{"--n-ctx", "99999999"}), 512, "out of range -> default")
	eq(t, headNCtx([]string{"--n-ctx", "1e3"}), 512, "not a number -> default")
	eq(t, headContextFull("session failed [Internal]: context"), false, "other codes stay 502")
}

func TestHeadDriverConfigChecks(t *testing.T) {
	bin := os.Args[0]
	ok := HeadDriverConfig{Mode: "on", Bin: bin, Allow: []string{bin}, MaxRestarts: 3, CooldownS: 60, TimeoutS: 300}
	if err := ok.validate("k"); err != nil {
		t.Fatal(err)
	}
	if err := (HeadDriverConfig{Mode: "off", Bin: "relative"}).validate(""); err != nil {
		t.Fatal("off must not validate anything else")
	}
	bad := []HeadDriverConfig{
		func() HeadDriverConfig { c := ok; c.Allow = []string{"/usr/bin/other"}; return c }(),       // not allow-listed
		func() HeadDriverConfig { c := ok; c.Bin = "head"; c.Allow = []string{"head"}; return c }(), // relative
		func() HeadDriverConfig { c := ok; c.Bin = bin + "/../" + "x"; return c }(),                 // unclean
		func() HeadDriverConfig { c := ok; c.Args = []string{"a\x00b"}; return c }(),                // NUL
		func() HeadDriverConfig { c := ok; c.MaxRestarts = 11; return c }(),                         // range
		func() HeadDriverConfig { c := ok; c.Mode = "maybe"; return c }(),                           // mode
	}
	for i, c := range bad {
		if c.validate("k") == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
	if ok.validate("") == nil {
		t.Error("head driver without a plan key accepted")
	}
	if c, err := loadHeadDriverConfig(func(k, d string) string {
		return map[string]string{"HEAD_DRIVER": "on", "HEAD_DRIVER_ARGS": `["--mode","serve"]`}[k]
	}); err == nil && (!c.on() || len(c.Args) != 2) {
		t.Errorf("env parse: %+v", c)
	}
}

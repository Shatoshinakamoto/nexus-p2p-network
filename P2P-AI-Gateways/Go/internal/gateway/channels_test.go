// channels_test.go - tests for the chat channel bridge (channels.go, channels_platforms.go).
//
// Covers: settings validation; linking with a one-time code (wrong, expired, reused codes; model allow-list; per-key
// cap; own links only); Ask-only answers through a real gateway and mock node; the not-linked reply once per hour; the
// hourly cap; /unlink; a revoked key; Telegram end to end against a fake Bot API (private chats only, token never
// logged); Slack and Discord signature checks (bad, stale, replayed) and their answers; and the links file (0600,
// damaged file refused).
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var codeInReply = regexp.MustCompile(`[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}`)

// channelsEnv is a gateway with channels on (Discord configured, so nothing dials out at start) and a mock node.
func channelsEnv(t *testing.T, mod func(*Config)) (*env, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	e := setup(t, func(c *Config) {
		c.Channels, c.ChannelsFile, c.ChannelsPerHour = "on", filepath.Join(dir, "channels.json"), 30
		c.ChannelsDiscordAppID, c.ChannelsDiscordPublicKey = "123456789012", hex.EncodeToString(pub)
		if mod != nil {
			mod(c)
		}
	})
	if err := e.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	e.addNode("n1", 24, nil)
	return e, priv
}

// linkAccount gets a code for (channel, user) and links it to key; it returns the link id.
func linkAccount(t *testing.T, e *env, channel, user, key string) string {
	t.Helper()
	reply := e.gw.channels.handle(context.Background(), channel, user, "/link")
	code := codeInReply.FindString(reply)
	if code == "" {
		t.Fatalf("no code in %q", reply)
	}
	r := e.call("POST", "/v1/channels/links", key, Map{"code": strings.ToLower(code), "model": "m"})
	if r.status != 200 {
		t.Fatalf("link: %d %s", r.status, r.text)
	}
	return r.json["id"].(string)
}

func TestChannelsSettings(t *testing.T) {
	good := func() Config {
		return Config{Channels: "on", ChannelsFile: "/x/c.json", ChannelsPerHour: 30, ChannelsTelegramTokenFile: "/x/tg"}
	}
	c := good()
	if err := validChannelsConfig(&c); err != nil {
		t.Fatal(err)
	}
	if err := validChannelsConfig(&Config{}); err != nil {
		t.Fatalf("off needs nothing: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"bad mode":         func(c *Config) { c.Channels = "all" },
		"redis":            func(c *Config) { c.RedisURL = "redis://r:6379" },
		"no file":          func(c *Config) { c.ChannelsFile = "" },
		"per hour 0":       func(c *Config) { c.ChannelsPerHour = 0 },
		"no channel":       func(c *Config) { c.ChannelsTelegramTokenFile = "" },
		"slack half":       func(c *Config) { c.ChannelsSlackTokenFile = "/x/s" },
		"discord half":     func(c *Config) { c.ChannelsDiscordAppID = "123456789012" },
		"discord bad id":   func(c *Config) { c.ChannelsDiscordAppID, c.ChannelsDiscordPublicKey = "abc", strings.Repeat("a", 64) },
		"discord bad key":  func(c *Config) { c.ChannelsDiscordAppID, c.ChannelsDiscordPublicKey = "123456789012", "zz" },
		"discord key size": func(c *Config) { c.ChannelsDiscordAppID, c.ChannelsDiscordPublicKey = "123456789012", "abcd" },
	} {
		c := good()
		mod(&c)
		if validChannelsConfig(&c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChannelsLinkAndAsk(t *testing.T) {
	e, _ := channelsEnv(t, nil)
	b := e.gw.channels
	ctx := context.Background()
	user, other := e.userKey(-1), e.userKey(-1)

	// Off routes: no key = 401; the GET lists the enabled channels and own links only.
	if r := e.call("GET", "/v1/channels", "", nil); r.status != 401 {
		t.Fatalf("anonymous: %d", r.status)
	}
	// Not linked: one fixed reply, then silence for an hour.
	if got := b.handle(ctx, channelTelegram, "42", "hello"); got != channelReplyNotLinked {
		t.Fatalf("not linked: %q", got)
	}
	if got := b.handle(ctx, channelTelegram, "42", "hello again"); got != "" {
		t.Fatalf("second not-linked reply: %q", got)
	}
	// SECURITY: wrong and malformed codes are refused (and counted).
	for _, bad := range []string{"AAAA-AAAA", "x", "", "AAAA-AAA1"} {
		if r := e.call("POST", "/v1/channels/links", user, Map{"code": bad, "model": "m"}); r.status != 400 {
			t.Fatalf("code %q: %d", bad, r.status)
		}
	}
	e.gw.fails.Success("127.0.0.1")
	// Strict body and model allow-list.
	reply := b.handle(ctx, channelTelegram, "42", "/link")
	code := codeInReply.FindString(reply)
	if r := e.call("POST", "/v1/channels/links", user, Map{"code": code, "model": "m", "extra": 1}); r.status != 400 {
		t.Fatalf("extra field: %d", r.status)
	}
	if r := e.call("POST", "/v1/channels/links", user, Map{"code": code, "model": "../x"}); r.status != 400 {
		t.Fatalf("bad model: %d", r.status)
	}
	r := e.call("POST", "/v1/channels/links", user, Map{"code": code, "model": "m"})
	if r.status != 200 || r.json["channel"] != channelTelegram || r.json["user"] != "42" {
		t.Fatalf("link: %d %s", r.status, r.text)
	}
	id := r.json["id"].(string)
	// SECURITY: a code is used once (CWE-294).
	if r := e.call("POST", "/v1/channels/links", other, Map{"code": code, "model": "m"}); r.status != 400 {
		t.Fatalf("reused code: %d", r.status)
	}
	e.gw.fails.Success("127.0.0.1")
	// Linked: an Ask answer from the mock node; /ask works too.
	if got := b.handle(ctx, channelTelegram, "42", "hello"); got != "mock:hello" {
		t.Fatalf("answer: %q", got)
	}
	if got := b.handle(ctx, channelTelegram, "42", "/ask what now"); got != "mock:what now" {
		t.Fatalf("/ask answer: %q", got)
	}
	if got := b.handle(ctx, channelTelegram, "42", "/link"); !strings.Contains(got, "already linked") {
		t.Fatalf("relink: %q", got)
	}
	// Own links only (CWE-639).
	if l := e.call("GET", "/v1/channels", other, nil).json["links"].([]any); len(l) != 0 {
		t.Fatalf("other key sees links: %v", l)
	}
	got := e.call("GET", "/v1/channels", user, nil).json
	if len(got["links"].([]any)) != 1 || got["channels"].([]any)[0] != channelDiscord {
		t.Fatalf("list: %v", got)
	}
	if r := e.call("DELETE", "/v1/channels/links/"+id, other, nil); r.status != 404 {
		t.Fatalf("other key unlinks: %d", r.status)
	}
	// The links file is owner-only and holds no message text.
	st, err := os.Stat(e.gw.Cfg.ChannelsFile)
	if err != nil || (!isWindows() && st.Mode().Perm() != 0o600) { // no Unix mode bits on Windows
		t.Fatalf("links file: %v %v", st, err)
	}
	raw, _ := os.ReadFile(e.gw.Cfg.ChannelsFile)
	if bytes.Contains(raw, []byte("hello")) || bytes.Contains(raw, []byte("mock:")) {
		t.Fatal("message text stored")
	}
	// Unlink from the page, then from the app.
	if r := e.call("DELETE", "/v1/channels/links/"+id, user, nil); r.status != 200 {
		t.Fatalf("unlink: %d", r.status)
	}
	if got := b.handle(ctx, channelTelegram, "42", "/unlink"); got != "This account is not linked." {
		t.Fatalf("unlink twice: %q", got)
	}
	linkAccount(t, e, channelTelegram, "42", user)
	if got := b.handle(ctx, channelTelegram, "42", "/unlink"); !strings.HasPrefix(got, "Unlinked") {
		t.Fatalf("app unlink: %q", got)
	}
	// Per-key cap.
	for i := 0; i < channelMaxLinksKey; i++ {
		linkAccount(t, e, channelDiscord, "u"+strconv.Itoa(i), other)
	}
	reply = b.handle(ctx, channelDiscord, "u-extra", "/link")
	if r := e.call("POST", "/v1/channels/links", other, Map{"code": codeInReply.FindString(reply), "model": "m"}); r.status != 409 {
		t.Fatalf("over the per-key cap: %d", r.status)
	}
	// A restart reads the same links back.
	b2 := &channelBridge{path: e.gw.Cfg.ChannelsFile, links: map[string]*channelLink{}}
	if err := b2.load(); err != nil || len(b2.links) != channelMaxLinksKey {
		t.Fatalf("reload: %v %d", err, len(b2.links))
	}
}

func TestChannelsLimitsAndRevokedKey(t *testing.T) {
	e, _ := channelsEnv(t, func(c *Config) { c.ChannelsPerHour = 2 })
	b := e.gw.channels
	ctx := context.Background()
	user := e.userKey(-1)
	linkAccount(t, e, channelSlack, "U1", user)
	for i := 0; i < 2; i++ {
		if got := b.handle(ctx, channelSlack, "U1", "q"); got != "mock:q" {
			t.Fatalf("answer %d: %q", i, got)
		}
	}
	// SECURITY: hourly cap per link (CWE-770).
	if got := b.handle(ctx, channelSlack, "U1", "q"); got != channelReplyLimit {
		t.Fatalf("over the cap: %q", got)
	}
	b.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	// SECURITY: a revoked key gets no answer (NIST AC-2).
	kid := ""
	for _, l := range b.links {
		kid = l.KeyID
	}
	if r := e.call("DELETE", "/v1/admin/keys/"+kid, adminKey, nil); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.text)
	}
	if got := b.handle(ctx, channelSlack, "U1", "q"); !strings.Contains(got, "no longer works") {
		t.Fatalf("revoked key: %q", got)
	}
	// Busy: all answer slots taken.
	for i := 0; i < channelParallel; i++ {
		b.sem <- struct{}{}
	}
	linkAccount(t, e, channelSlack, "U2", e.userKey(-1))
	if got := b.handle(ctx, channelSlack, "U2", "q"); got != channelReplyBusy {
		t.Fatalf("busy: %q", got)
	}
}

func TestChannelsDamagedFileStopsStart(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "channels.json")
	if err := os.WriteFile(f, []byte(`{"version":1,"links":[{"id":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &channelBridge{path: f, links: map[string]*channelLink{}}
	if b.load() == nil {
		t.Fatal("damaged file accepted")
	}
	if isWindows() {
		return // SECURITY: Windows has no group/other mode bits; the folder ACL protects the file there.
	}
	_ = os.WriteFile(f, []byte(`{"version":1,"links":[]}`), 0o644)
	_ = os.Chmod(f, 0o644)
	if b.load() == nil {
		t.Fatal("group-readable file accepted")
	}
}

// fakeTelegram is a Bot API stand-in: it hands out queued updates once and records sendMessage calls.
type fakeTelegram struct {
	mu    sync.Mutex
	queue []Map
	sent  []Map
	next  int64
}

func (f *fakeTelegram) push(chatType string, from int64, text string) {
	f.mu.Lock()
	f.next++
	f.queue = append(f.queue, Map{"update_id": f.next, "message": Map{"text": text, "from": Map{"id": from, "is_bot": false},
		"chat": Map{"id": from, "type": chatType}}})
	f.mu.Unlock()
}

func (f *fakeTelegram) waitSent(t *testing.T, n int) []Map {
	t.Helper()
	for i := 0; i < 300; i++ {
		f.mu.Lock()
		if len(f.sent) >= n {
			out := append([]Map{}, f.sent...)
			f.mu.Unlock()
			return out
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("telegram: fewer than %d replies", n)
	return nil
}

func TestChannelsTelegramEndToEnd(t *testing.T) {
	e, _ := channelsEnv(t, nil)
	b := e.gw.channels
	const token = "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	ft := &fakeTelegram{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bot" + token + "/getUpdates":
			ft.mu.Lock()
			q := ft.queue
			ft.queue = nil
			ft.mu.Unlock()
			if len(q) == 0 {
				time.Sleep(20 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(Map{"ok": true, "result": q})
		case "/bot" + token + "/sendMessage":
			var m Map
			_ = json.NewDecoder(r.Body).Decode(&m)
			ft.mu.Lock()
			ft.sent = append(ft.sent, m)
			ft.mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	b.client = srv.Client()
	b.tg = &telegramChannel{b: b, token: token, base: srv.URL}
	b.wg.Add(1)
	go b.tg.loop()

	ft.push("group", 7, "/link") // SECURITY: groups are ignored, a code never lands in a group
	ft.push("private", 7, "/link")
	sent := ft.waitSent(t, 1)
	code := codeInReply.FindString(sent[0]["text"].(string))
	if code == "" || sent[0]["chat_id"].(float64) != 7 {
		t.Fatalf("link reply: %v", sent[0])
	}
	if r := e.call("POST", "/v1/channels/links", e.userKey(-1), Map{"code": code, "model": "m"}); r.status != 200 {
		t.Fatalf("link: %d %s", r.status, r.text)
	}
	ft.push("private", 7, "how are you")
	sent = ft.waitSent(t, 2)
	if sent[1]["text"] != "mock:how are you" {
		t.Fatalf("answer: %v", sent[1])
	}
	time.Sleep(50 * time.Millisecond)
	ft.mu.Lock()
	n := len(ft.sent)
	ft.mu.Unlock()
	if n != 2 {
		t.Fatalf("a group message got a reply (%d replies)", n)
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), code) {
		t.Fatal("token or code in the logs")
	}
}

func slackSign(secret, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("v0:" + ts + ":"))
	m.Write(body)
	return "v0=" + hex.EncodeToString(m.Sum(nil))
}

func TestChannelsSlackEvents(t *testing.T) {
	dir := t.TempDir()
	const secret = "0123456789abcdef0123456789abcdef"
	tok := writeFile0600(t, dir, "slack-token", "xoxb-1234567890-abcdefghij\n")
	sec := writeFile0600(t, dir, "slack-secret", secret+"\n")
	e, _ := channelsEnv(t, func(c *Config) { c.ChannelsSlackTokenFile, c.ChannelsSlackSecretFile = tok, sec })
	b := e.gw.channels
	var mu sync.Mutex
	var posted []Map
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat.postMessage" || r.Header.Get("Authorization") != "Bearer xoxb-1234567890-abcdefghij" {
			w.WriteHeader(403)
			return
		}
		var m Map
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		posted = append(posted, m)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(api.Close)
	b.client, b.slack.base = api.Client(), api.URL
	post := func(body Map, ts, sig string) resp {
		raw, _ := json.Marshal(body)
		if sig == "" {
			sig = slackSign(secret, ts, raw)
		}
		return e.callRaw("POST", "/v1/channels/slack/events", raw, "X-Slack-Request-Timestamp", ts, "X-Slack-Signature", sig)
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	// URL verification.
	if r := post(Map{"type": "url_verification", "challenge": "abc"}, now, ""); r.status != 200 || r.json["challenge"] != "abc" {
		t.Fatalf("challenge: %d %s", r.status, r.text)
	}
	// SECURITY: a bad signature and a stale timestamp are refused (CWE-345, CWE-294).
	if r := post(Map{"type": "url_verification", "challenge": "abc"}, now, "v0="+strings.Repeat("0", 64)); r.status != 401 {
		t.Fatalf("bad signature: %d", r.status)
	}
	old := strconv.FormatInt(time.Now().Unix()-600, 10)
	if r := post(Map{"type": "url_verification", "challenge": "abc"}, old, ""); r.status != 401 {
		t.Fatalf("stale: %d", r.status)
	}
	linkAccount(t, e, channelSlack, "U0123", e.userKey(-1))
	ev := Map{"type": "event_callback", "event_id": "Ev1", "event": Map{"type": "message", "channel_type": "im", "user": "U0123", "text": "hi there", "channel": "D0123ABC"}}
	if r := post(ev, now, ""); r.status != 200 {
		t.Fatalf("event: %d", r.status)
	}
	// A Slack retry of the same event is not answered twice; a bot message is ignored.
	if r := post(ev, now, ""); r.status != 200 {
		t.Fatalf("retry: %d", r.status)
	}
	bot := Map{"type": "event_callback", "event_id": "Ev2", "event": Map{"type": "message", "channel_type": "im", "user": "U0123", "text": "loop", "channel": "D0123ABC", "bot_id": "B1"}}
	post(bot, now, "")
	for i := 0; i < 200; i++ {
		mu.Lock()
		n := len(posted)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(posted) != 1 || posted[0]["text"] != "mock:hi there" || posted[0]["channel"] != "D0123ABC" {
		t.Fatalf("posted: %v", posted)
	}
}

func TestChannelsDiscordInteractions(t *testing.T) {
	e, priv := channelsEnv(t, nil)
	b := e.gw.channels
	var mu sync.Mutex
	var edits []Map
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || !strings.HasPrefix(r.URL.Path, "/webhooks/123456789012/") {
			w.WriteHeader(404)
			return
		}
		var m Map
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		edits = append(edits, m)
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(api.Close)
	b.client, b.discord.base = api.Client(), api.URL
	post := func(body Map, ts string, key ed25519.PrivateKey) resp {
		raw, _ := json.Marshal(body)
		sig := hex.EncodeToString(ed25519.Sign(key, append([]byte(ts), raw...)))
		return e.callRaw("POST", "/v1/channels/discord/interactions", raw, "X-Signature-Timestamp", ts, "X-Signature-Ed25519", sig)
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	if r := post(Map{"type": 1}, now, priv); r.status != 200 || r.json["type"].(float64) != 1 {
		t.Fatalf("ping: %d %s", r.status, r.text)
	}
	// SECURITY: a signature by another key and a stale timestamp are refused (CWE-347, CWE-294).
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	if r := post(Map{"type": 1}, now, otherKey); r.status != 401 {
		t.Fatalf("forged: %d", r.status)
	}
	if r := post(Map{"type": 1}, strconv.FormatInt(time.Now().Unix()-900, 10), priv); r.status != 401 {
		t.Fatalf("stale: %d", r.status)
	}
	// /link answers ephemerally with a code.
	r := post(Map{"type": 2, "token": strings.Repeat("t", 40), "member": Map{"user": Map{"id": "555"}}, "data": Map{"name": "link"}}, now, priv)
	data, _ := r.json["data"].(map[string]any)
	code := codeInReply.FindString(fmtAny(data["content"]))
	if r.status != 200 || code == "" || data["flags"].(float64) != 64 {
		t.Fatalf("link: %d %s", r.status, r.text)
	}
	if lr := e.call("POST", "/v1/channels/links", e.userKey(-1), Map{"code": code, "model": "m"}); lr.status != 200 {
		t.Fatalf("link: %d", lr.status)
	}
	r = post(Map{"type": 2, "token": strings.Repeat("t", 40), "user": Map{"id": "555"}, "data": Map{"name": "ask",
		"options": []Map{{"name": "prompt", "value": "ping?"}}}}, now, priv)
	if r.status != 200 || r.json["type"].(float64) != 5 {
		t.Fatalf("deferred: %d %s", r.status, r.text)
	}
	for i := 0; i < 200; i++ {
		mu.Lock()
		n := len(edits)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(edits) != 1 || edits[0]["content"] != "mock:ping?" {
		t.Fatalf("edits: %v", edits)
	}
}

func fmtAny(v any) string { s, _ := v.(string); return s }

// callRaw posts raw bytes with headers (for signed webhooks).
func (e *env) callRaw(method, path string, body []byte, hdr ...string) resp {
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	r, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	var m Map
	_ = json.Unmarshal(raw, &m)
	return resp{status: r.StatusCode, json: m, text: string(raw)}
}

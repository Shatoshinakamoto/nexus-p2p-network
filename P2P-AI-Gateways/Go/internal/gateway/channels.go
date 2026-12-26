// channels.go - chat channels (PRV-23m H3, the private master repository, docs/features/chat-phase-m-design.md section 2.3; public
// page docs/features/chat-channels.md): the same assistant reached from Telegram, Slack or Discord.
//
// Purpose: a person links a chat-app account to their own API key once, then asks questions from that app. The bridge
// answers with one Ask-mode completion as that key: no tools, no approvals, no connectors, the key's own model list,
// limits and trust floor. Messages and answers are not stored.
//
// Linking: the person sends /link to the bot and gets a one-time code (10 minutes, CSPRNG, 40 bits); while signed in on
// the chat page they enter it (POST /v1/channels/links with their key). /unlink in the app or DELETE on the page ends it.
//
// Settings (off by default; at least one channel when on):
//
//	GATEWAY_CHANNELS                              off | on (any key may link; refused with GATEWAY_REDIS_URL)
//	GATEWAY_CHANNELS_FILE                         0600 links file (channel, platform user id, key id, model)
//	GATEWAY_CHANNELS_PER_HOUR                     messages per link per hour, 1-600, default 30
//	GATEWAY_CHANNELS_TELEGRAM_TOKEN_FILE          0600 file with the Telegram bot token (long polling, no inbound port)
//	GATEWAY_CHANNELS_SLACK_TOKEN_FILE             0600 file with the Slack bot token (xoxb-...)
//	GATEWAY_CHANNELS_SLACK_SIGNING_SECRET_FILE    0600 file with the Slack signing secret (POST /v1/channels/slack/events)
//	GATEWAY_CHANNELS_DISCORD_APP_ID               the Discord application id (digits)
//	GATEWAY_CHANNELS_DISCORD_PUBLIC_KEY           its Ed25519 public key, 64 hex (POST /v1/channels/discord/interactions)
//
// Routes: GET /v1/channels, POST /v1/channels/links, DELETE /v1/channels/links/{id} (any key, own links only);
// POST /v1/channels/slack/events and POST /v1/channels/discord/interactions (no key: platform signatures).
//
// Inputs / trust boundaries: platform messages (untrusted text from anyone who can message the bot), platform webhook
// requests (authenticated by signature), the signed-in key holder's link request. Outputs: one model answer per message
// to the platform API, the links file.
//
// Security controls:
//   - Least privilege (NIST AC-6, OWASP LLM06): Ask only; a channel can never call tools, approve anything or use a
//     connector. Every message re-checks the key (revoked = no answer), its model list and limits (g.enforce).
//   - Authentication: linking needs the one-time code from the bot AND the person's key on the page (NIST IA-2); a
//     wrong code counts towards the address lockout (CWE-307). Slack requests carry HMAC-SHA256 over the timestamp and
//     body, Discord requests Ed25519 over timestamp and body; both are checked with the exact raw body, constant-time,
//     with a 5-minute window, before any field is read (CWE-345, CWE-347, CWE-294).
//   - Secrets: bot tokens and the signing secret live in 0600 files, are never logged or returned; HTTP errors that
//     contain the Telegram URL (token in the path) are never logged (CWE-522, CWE-532).
//   - Abuse (CWE-770, ADR-053): per-link hourly cap, 8 answers at once, link codes and the "not linked" reply list are
//     bounded (codes refuse when full, the reply list evicts the oldest), at most 5 links per key and 10,000 in all.
//   - Privacy: no message or answer text is stored or logged; logs carry channel names, link ids and codes only.
//   - Output: answers are plain text, capped per platform; the platform renders them (no HTML built here).
//
// Dependencies: Go standard library only (net/http, crypto/hmac, crypto/ed25519).
package gateway

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	channelTelegram = "telegram"
	channelSlack    = "slack"
	channelDiscord  = "discord"

	channelMaxText       = 4000             // longest message taken from a platform
	channelCodeTTL       = 10 * time.Minute // one-time link code lifetime
	channelMaxCodes      = 1000             // codes waiting at once (refuse when full)
	channelMaxNags       = 10000            // "not linked" replies remembered (evict oldest)
	channelMaxLinks      = 10000            // links on this gateway
	channelMaxLinksKey   = 5                // links per key
	channelParallel      = 8                // answers in flight
	channelAnswerTimeout = 120 * time.Second
	channelMaxTokens     = 1024
	channelMaxBody       = 64 << 10 // webhook bodies
)

var (
	channelUserRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	channelModelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`) // and no ".." (validChannelModel)
	channelCodeRe  = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-?[A-HJ-NP-Z2-9]{4}$`)
	channelLinkRe  = regexp.MustCompile(`^chl_[0-9a-f]{16}$`)
	discordAppRe   = regexp.MustCompile(`^[0-9]{5,25}$`)
)

// channelCodeAlphabet has no 0/O/1/I so codes read aloud and typed correctly.
const channelCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// Fixed replies (no model involved).
const (
	channelReplyNotLinked = "This assistant answers linked accounts only. Send /link to get a code, then enter it on the chat page (Channels) while signed in."
	channelReplyBusy      = "Too many questions right now. Please try again in a minute."
	channelReplyLimit     = "You reached this hour's message limit for this link. Please try again later."
	channelReplyFailed    = "The assistant could not answer this time. Please try again later."
)

// validChannelModel allow-lists a model name (CWE-20): the registry's name characters, no "..".
func validChannelModel(m string) bool {
	return channelModelRe.MatchString(m) && !strings.Contains(m, "..")
}

// channelsConfigFromEnv reads the GATEWAY_CHANNELS_* settings; g is ConfigFromEnv's GATEWAY_ getter.
func channelsConfigFromEnv(c *Config, g func(key, def string) string, num func(key string, def float64) float64) {
	c.Channels = strings.ToLower(strings.TrimSpace(g("CHANNELS", "off")))
	c.ChannelsFile = strings.TrimSpace(g("CHANNELS_FILE", ""))
	c.ChannelsPerHour = int(num("CHANNELS_PER_HOUR", 30))
	c.ChannelsTelegramTokenFile = strings.TrimSpace(g("CHANNELS_TELEGRAM_TOKEN_FILE", ""))
	c.ChannelsSlackTokenFile = strings.TrimSpace(g("CHANNELS_SLACK_TOKEN_FILE", ""))
	c.ChannelsSlackSecretFile = strings.TrimSpace(g("CHANNELS_SLACK_SIGNING_SECRET_FILE", ""))
	c.ChannelsDiscordAppID = strings.TrimSpace(g("CHANNELS_DISCORD_APP_ID", ""))
	c.ChannelsDiscordPublicKey = strings.ToLower(strings.TrimSpace(g("CHANNELS_DISCORD_PUBLIC_KEY", "")))
}

// validChannelsConfig checks the settings (CWE-20); unknown modes and half-configured channels stop start-up.
func validChannelsConfig(c *Config) error {
	switch c.Channels {
	case "", "off":
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_CHANNELS must be off or on")
	}
	if c.RedisURL != "" {
		// The link codes live in this process; a second replica would not know them.
		return errors.New("GATEWAY_CHANNELS needs a single gateway (unset GATEWAY_REDIS_URL)")
	}
	if c.ChannelsFile == "" {
		return errors.New("GATEWAY_CHANNELS=on needs GATEWAY_CHANNELS_FILE")
	}
	if c.ChannelsPerHour < 1 || c.ChannelsPerHour > 600 {
		return errors.New("GATEWAY_CHANNELS_PER_HOUR must be 1-600")
	}
	if (c.ChannelsSlackTokenFile == "") != (c.ChannelsSlackSecretFile == "") {
		return errors.New("GATEWAY_CHANNELS_SLACK_TOKEN_FILE and GATEWAY_CHANNELS_SLACK_SIGNING_SECRET_FILE go together")
	}
	if (c.ChannelsDiscordAppID == "") != (c.ChannelsDiscordPublicKey == "") {
		return errors.New("GATEWAY_CHANNELS_DISCORD_APP_ID and GATEWAY_CHANNELS_DISCORD_PUBLIC_KEY go together")
	}
	if c.ChannelsDiscordAppID != "" {
		if !discordAppRe.MatchString(c.ChannelsDiscordAppID) {
			return errors.New("GATEWAY_CHANNELS_DISCORD_APP_ID must be the application id (digits)")
		}
		if _, err := parseDiscordKey(c.ChannelsDiscordPublicKey); err != nil {
			return err
		}
	}
	if c.ChannelsTelegramTokenFile == "" && c.ChannelsSlackTokenFile == "" && c.ChannelsDiscordAppID == "" {
		return errors.New("GATEWAY_CHANNELS=on needs at least one channel (Telegram, Slack or Discord settings)")
	}
	return nil
}

// channelLink binds one platform account to one key.
type channelLink struct {
	ID      string `json:"id"`
	Channel string `json:"channel"`
	User    string `json:"user"`
	KeyID   string `json:"key_id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
}

type channelsFile struct {
	Version int           `json:"version"`
	Links   []channelLink `json:"links"`
}

type channelCode struct {
	channel, user string
	exp           int64
}

// channelBridge holds the links and the platform adapters.
type channelBridge struct {
	g       *Gateway
	path    string
	perHour int
	now     func() time.Time
	client  *http.Client
	sem     chan struct{}
	ctx     context.Context
	stop    context.CancelFunc
	wg      sync.WaitGroup

	mu    sync.Mutex
	links map[string]*channelLink // channel + "\x00" + user
	codes map[string]channelCode  // code (no dash) -> who asked
	rate  map[string][]int64      // link id -> message times in the last hour
	nags  map[string]float64      // channel + user -> last "not linked" reply (unix)

	tg      *telegramChannel
	slack   *slackChannel
	discord *discordChannel
	// answer is the model call (tests replace it); nil = channelAsk.
	answer func(ctx context.Context, l channelLink) func(text string) (string, string)
}

// initChannels opens the links file and starts the adapters (server.go New). Errors stop start-up (CWE-636).
func (g *Gateway) initChannels() error {
	c := &g.Cfg
	if c.Channels != "on" {
		return nil
	}
	ctx, stop := context.WithCancel(context.Background())
	b := &channelBridge{g: g, path: c.ChannelsFile, perHour: c.ChannelsPerHour, now: time.Now, sem: make(chan struct{}, channelParallel),
		ctx: ctx, stop: stop, links: map[string]*channelLink{}, codes: map[string]channelCode{}, rate: map[string][]int64{}, nags: map[string]float64{},
		client: &http.Client{Timeout: 40 * time.Second,
			// SECURITY: platform APIs never redirect us elsewhere with a token (CWE-601, CWE-918).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := b.load(); err != nil {
		stop()
		return err
	}
	var err error
	if c.ChannelsTelegramTokenFile != "" {
		if b.tg, err = newTelegramChannel(b, c.ChannelsTelegramTokenFile); err != nil {
			stop()
			return err
		}
	}
	if c.ChannelsSlackTokenFile != "" {
		if b.slack, err = newSlackChannel(b, c.ChannelsSlackTokenFile, c.ChannelsSlackSecretFile); err != nil {
			stop()
			return err
		}
	}
	if c.ChannelsDiscordAppID != "" {
		if b.discord, err = newDiscordChannel(b, c.ChannelsDiscordAppID, c.ChannelsDiscordPublicKey); err != nil {
			stop()
			return err
		}
	}
	g.channels = b
	if b.tg != nil {
		b.wg.Add(1)
		go b.tg.loop()
	}
	log.Printf("channels: on (telegram %v, slack %v, discord %v, %d links)", b.tg != nil, b.slack != nil, b.discord != nil, len(b.links))
	return nil
}

// close stops the adapters and waits for answers in flight.
func (b *channelBridge) close() {
	b.stop()
	b.wg.Wait()
}

func (b *channelBridge) load() error {
	raw, err := os.ReadFile(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("cannot read GATEWAY_CHANNELS_FILE")
	}
	if err := readOwnerOnly(b.path, "GATEWAY_CHANNELS_FILE"); err != nil {
		return err // SECURITY: an owner-only file (CWE-732)
	}
	var f channelsFile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != 1 || len(f.Links) > channelMaxLinks {
		return errors.New("GATEWAY_CHANNELS_FILE is damaged") // fail closed (CWE-636)
	}
	for i := range f.Links {
		l := f.Links[i]
		if !channelLinkRe.MatchString(l.ID) || !channelKnown(l.Channel) || !channelUserRe.MatchString(l.User) || l.KeyID == "" || !validChannelModel(l.Model) {
			return errors.New("GATEWAY_CHANNELS_FILE has a damaged link")
		}
		b.links[l.Channel+"\x00"+l.User] = &l
	}
	return nil
}

// saveLocked writes the links file atomically (0600). Caller holds b.mu.
func (b *channelBridge) saveLocked() error {
	f := channelsFile{Version: 1, Links: []channelLink{}}
	for _, l := range b.links {
		f.Links = append(f.Links, *l)
	}
	raw, _ := json.Marshal(f)
	return writeFileAtomic(b.path, raw)
}

func channelKnown(c string) bool {
	return c == channelTelegram || c == channelSlack || c == channelDiscord
}

// enabled lists the channels this gateway offers.
func (b *channelBridge) enabled() []string {
	out := []string{}
	if b.tg != nil {
		out = append(out, channelTelegram)
	}
	if b.slack != nil {
		out = append(out, channelSlack)
	}
	if b.discord != nil {
		out = append(out, channelDiscord)
	}
	return out
}

// newCode makes a one-time link code for a platform account, or "" when the code table is full.
func (b *channelBridge) newCode(channel, user string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	code := make([]byte, 8)
	for i, x := range buf {
		code[i] = channelCodeAlphabet[int(x)%len(channelCodeAlphabet)] // 256 % 32 == 0: no bias
	}
	now := b.now().Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, c := range b.codes {
		if c.exp <= now || (c.channel == channel && c.user == user) {
			delete(b.codes, k) // expired, or this account's older code (one code per account)
		}
	}
	if len(b.codes) >= channelMaxCodes {
		return "" // SECURITY: refuse rather than drop someone's live code (ADR-053, CWE-770)
	}
	b.codes[string(code)] = channelCode{channel: channel, user: user, exp: now + int64(channelCodeTTL/time.Second)}
	return string(code[:4]) + "-" + string(code[4:])
}

// handle answers one platform message from an account. It returns the reply text, or "" for no reply.
// Commands: /link, /unlink, /start (Telegram's first message), /ask <text>; anything else is a question.
func (b *channelBridge) handle(ctx context.Context, channel, user, text string) string {
	if !channelUserRe.MatchString(user) {
		return ""
	}
	text = strings.TrimSpace(text)
	if len(text) > channelMaxText {
		text = text[:channelMaxText]
	}
	cmd := strings.ToLower(strings.Fields(text + " x")[0])
	if i := strings.IndexByte(cmd, '@'); i > 0 {
		cmd = cmd[:i] // Telegram group form /link@botname
	}
	key := channel + "\x00" + user
	switch cmd {
	case "/link", "/start":
		b.mu.Lock()
		_, linked := b.links[key]
		b.mu.Unlock()
		if linked {
			return "This account is already linked. Send /unlink to remove the link."
		}
		code := b.newCode(channel, user)
		if code == "" {
			return channelReplyBusy
		}
		log.Printf("channels: %s link code issued", channel)
		return "Your link code is " + code + ". Open the chat page while signed in, choose Channels, and enter it within 10 minutes. Never share this code."
	case "/unlink":
		b.mu.Lock()
		l := b.links[key]
		if l != nil {
			delete(b.links, key)
			delete(b.rate, l.ID)
			if err := b.saveLocked(); err != nil {
				b.links[key] = l // fail closed: keep the file and memory in step
				b.mu.Unlock()
				return channelReplyFailed
			}
		}
		b.mu.Unlock()
		if l == nil {
			return "This account is not linked."
		}
		log.Printf("channels: link %s removed from the %s app", l.ID, channel)
		return "Unlinked. This account can no longer use the assistant until you link it again."
	case "/ask":
		text = strings.TrimSpace(text[len(strings.Fields(text)[0]):])
	}
	if text == "" {
		return ""
	}
	now := b.now()
	b.mu.Lock()
	l := b.links[key]
	if l == nil {
		// SECURITY: one fixed reply per account per hour, list bounded (CWE-770, ADR-053).
		last, seen := b.nags[key]
		if seen && float64(now.Unix())-last < 3600 {
			b.mu.Unlock()
			return ""
		}
		if !seen && len(b.nags) >= channelMaxNags {
			evictOldest(b.nags, func(v float64) float64 { return v })
		}
		b.nags[key] = float64(now.Unix())
		b.mu.Unlock()
		return channelReplyNotLinked
	}
	// SECURITY: per-link hourly cap (CWE-770).
	ts := b.rate[l.ID][:0:0]
	for _, t := range b.rate[l.ID] {
		if now.Unix()-t < 3600 {
			ts = append(ts, t)
		}
	}
	if len(ts) >= b.perHour {
		b.rate[l.ID] = ts
		b.mu.Unlock()
		return channelReplyLimit
	}
	b.rate[l.ID] = append(ts, now.Unix())
	link := *l
	b.mu.Unlock()
	select {
	case b.sem <- struct{}{}:
		defer func() { <-b.sem }()
	default:
		return channelReplyBusy
	}
	ask := b.answer
	if ask == nil {
		ask = b.channelAsk
	}
	reply, code := ask(ctx, link)(text)
	log.Printf("channels: %s link %s answered (%s)", channel, link.ID, code)
	return reply
}

// channelAsk runs one Ask-mode completion as the linked key. It returns the answer and a fixed code for the log.
//
// SECURITY: no tools, no files, no connectors (OWASP LLM06); the key, its model list and limits are re-checked on
// every message (NIST AC-2, AC-3); the trust floor is the key's own (NIST AC-4).
func (b *channelBridge) channelAsk(ctx context.Context, l channelLink) func(string) (string, string) {
	return func(text string) (string, string) {
		g := b.g
		key := g.Keys.lookup(l.KeyID)
		if key == nil {
			return "The key behind this link no longer works. Send /unlink, then link again from the chat page.", "key_revoked"
		}
		if !key.MayUse(l.Model) {
			return "This link's model is no longer allowed for your key. Link again from the chat page to pick another.", "model_not_allowed"
		}
		if e := g.enforce(key); e != nil {
			return channelReplyLimit, e.code
		}
		ctx, cancel := context.WithTimeout(ctx, channelAnswerTimeout)
		defer cancel()
		msgs := []Map{
			{"role": "system", "content": "You are answering through a chat app. Answer in plain text without tables, and keep it short."},
			{"role": "user", "content": text},
		}
		res, _, _, _, e := g.completeOnce(ctx, key, g.Keys.TrustOf(key), l.Model, msgs, nil, Map{"num_predict": float64(channelMaxTokens)}, true)
		if e != nil {
			return channelReplyFailed, e.code
		}
		ans := strings.TrimSpace(answerText(res))
		if ans == "" {
			return channelReplyFailed, "empty"
		}
		return ans, "ok"
	}
}

// capReply shortens an answer to a platform's limit (runes, not bytes).
func capReply(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// channelRoute serves the channel routes. handled is false for other paths.
func (g *Gateway) channelRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	if p != "/v1/channels" && !strings.HasPrefix(p, "/v1/channels/") {
		return false, nil
	}
	b := g.channels
	if b == nil {
		return true, newErr(404, "chat channels are off on this gateway (GATEWAY_CHANNELS)", "channels_off")
	}
	switch p {
	case "/v1/channels/slack/events":
		if b.slack == nil {
			return true, newErr(404, "not found", "not_found")
		}
		return true, b.slack.events(w, r)
	case "/v1/channels/discord/interactions":
		if b.discord == nil {
			return true, newErr(404, "not found", "not_found")
		}
		return true, b.discord.interactions(w, r)
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	switch {
	case p == "/v1/channels" && r.Method == http.MethodGet:
		return true, ok(w, Map{"object": "channels", "channels": b.enabled(), "links": b.linksOf(k.ID)})
	case p == "/v1/channels/links" && r.Method == http.MethodPost:
		return true, b.link(w, r, k, ip)
	case strings.HasPrefix(p, "/v1/channels/links/") && r.Method == http.MethodDelete:
		return true, b.unlink(w, k, ip, strings.TrimPrefix(p, "/v1/channels/links/"))
	case p == "/v1/channels" || p == "/v1/channels/links" || strings.HasPrefix(p, "/v1/channels/links/"):
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	return true, newErr(404, "not found", "not_found")
}

func (b *channelBridge) linksOf(keyID string) []Map {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Map{}
	for _, l := range b.links {
		if l.KeyID == keyID {
			// The platform user id is shown to its owner only, so they can tell their accounts apart.
			out = append(out, Map{"id": l.ID, "channel": l.Channel, "user": l.User, "model": l.Model, "created": l.Created})
		}
	}
	return out
}

// link binds the account behind a one-time code to the caller's key.
//
// SECURITY: strict body; a wrong or expired code counts towards the address lockout (CWE-307); the code is spent at
// once (CWE-294); the model must be on the key's list (CWE-639).
func (b *channelBridge) link(w http.ResponseWriter, r *http.Request, k *APIKey, ip string) *apiErr {
	var in struct {
		Code  string `json:"code"`
		Model string `json:"model"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		return newErr(400, `body must be {"code": "...", "model": "..."}`, "bad_request")
	}
	code := strings.ToUpper(strings.TrimSpace(in.Code))
	if !validChannelModel(in.Model) || !k.MayUse(in.Model) {
		return newErr(400, "model is not one this key may use", "bad_request")
	}
	if !channelCodeRe.MatchString(code) {
		b.g.fails.Failure(ip)
		return newErr(400, "invalid or expired link code", "invalid_code")
	}
	code = strings.ReplaceAll(code, "-", "")
	now := b.now().Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	c, found := b.codes[code]
	if !found || c.exp <= now {
		delete(b.codes, code)
		b.g.fails.Failure(ip)
		return newErr(400, "invalid or expired link code", "invalid_code")
	}
	delete(b.codes, code)
	own := 0
	for _, l := range b.links {
		if l.KeyID == k.ID {
			own++
		}
	}
	key := c.channel + "\x00" + c.user
	_, relink := b.links[key]
	if !relink && (own >= channelMaxLinksKey || len(b.links) >= channelMaxLinks) {
		return newErr(409, fmt.Sprintf("at most %d links per key", channelMaxLinksKey), "too_many_links")
	}
	l := &channelLink{ID: "chl_" + randHex(8), Channel: c.channel, User: c.user, KeyID: k.ID, Model: in.Model, Created: now}
	old := b.links[key]
	b.links[key] = l
	if err := b.saveLocked(); err != nil {
		if old != nil {
			b.links[key] = old
		} else {
			delete(b.links, key)
		}
		return newErr(500, "could not save the link", "internal")
	}
	b.g.fails.Success(ip)
	b.g.auditAdd(auditEvent{At: now, Kind: "change", Method: "POST", Path: "/v1/channels/links/" + l.ID, KeyID: k.ID, IP: ip, Status: 200})
	log.Printf("channels: link %s created for a %s account", l.ID, l.Channel)
	return ok(w, Map{"object": "channel_link", "id": l.ID, "channel": l.Channel, "user": l.User, "model": l.Model, "created": l.Created})
}

func (b *channelBridge) unlink(w http.ResponseWriter, k *APIKey, ip, id string) *apiErr {
	if !channelLinkRe.MatchString(id) {
		return newErr(404, "no such link", "not_found")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, l := range b.links {
		if l.ID == id && l.KeyID == k.ID { // SECURITY: own links only (CWE-639)
			delete(b.links, key)
			delete(b.rate, l.ID)
			if err := b.saveLocked(); err != nil {
				b.links[key] = l
				return newErr(500, "could not save", "internal")
			}
			b.g.auditAdd(auditEvent{At: b.now().Unix(), Kind: "change", Method: "DELETE", Path: "/v1/channels/links/" + id, KeyID: k.ID, IP: ip, Status: 200})
			return ok(w, Map{"object": "channel_link", "id": id, "deleted": true})
		}
	}
	return newErr(404, "no such link", "not_found")
}

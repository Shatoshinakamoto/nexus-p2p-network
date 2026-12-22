package gateway

// public_offer.go -- the gateway picks an open federation hub from discovery by itself
// (GATEWAY_PUBLIC_OFFER; ADR-021 phase 3d, docs/features/public-offer-auto.md).
//
// The offering member (federation_member.go) used to need a fixed hub address and pinned hub keys.
// With PublicOffer on, this file fetches the signed adverts from the directories the operator listed,
// verifies each one, keeps those that offer a hub (hub_url + hub_public_key), measures the round trip to
// each with a signed probe, and chooses one of the fastest PublicOfferTop at random so load spreads.
// The member then joins that hub without a token (FederationOpen) and pins the advertised hub key.
//
// Inputs: directory and probe answers (untrusted). Output: a hub address and hub key for the member.
// Security controls:
//   - adverts are verified exactly like the node does (Ed25519 over canonical JSON, id derived from the
//     key, expiry, https-only public endpoints, unknown fields refused): CWE-345, CWE-290, CWE-20;
//   - latency is measured here, never read from the advert; the probe reply must verify under the advertised
//     key and echo a fresh nonce (CWE-294);
//   - connections refuse loopback/private/link-local/metadata addresses AFTER name resolution, in the dialer
//     (DNS rebinding, CWE-918); no redirects; size and time caps (CWE-400);
//   - a discovered hub gets no trust beyond what the hub itself gives: members join it at public trust
//     and work for it runs only on nodes that opted in (serve_public_network), see public-offer.md;
//   - the gateway never picks itself, a denylisted id, or an advert without a hub.
// Dependencies: Go standard library, and netguard of this repository's Go node module (the shared address rule).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

const (
	offerSigPrefix   = "P2PAD-V1\n"
	offerProbePrefix = "P2PPROBE-V1\n"
	offerAdvertMax   = 4096
	offerMaxLifetime = 86400
	offerMaxSkew     = 120
	offerMaxAdverts  = 500
	offerListMax     = 2 << 20
	offerProbeMax    = 2048
	offerMaxDirs     = 8
	// offerMaxFails is how many failed connects in a row make the member look for another hub.
	offerMaxFails = 5
)

var (
	offerHexKeyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	offerIDRe     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	offerGWIDRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// validPublicOffer checks the PUBLIC_OFFER settings. SECURITY: fixed hub settings are refused together with
// discovery, so a stale pin can neither silently win over nor silently weaken a discovered hub (CWE-636).
func validPublicOffer(c *Config) error {
	if !c.FederationOpen {
		return errors.New("GATEWAY_PUBLIC_OFFER needs GATEWAY_FEDERATION_OPEN=true (a discovered hub is joined without a token)")
	}
	if c.FederationURL != "" || len(c.FederationHubKeys) > 0 || c.FederationCAFile != "" || c.FederationTLSPin != "" {
		return errors.New("GATEWAY_PUBLIC_OFFER picks the hub itself: unset GATEWAY_FEDERATION_URL, GATEWAY_FEDERATION_HUB_KEYS, GATEWAY_FEDERATION_CA_FILE and GATEWAY_FEDERATION_TLS_PIN_SHA256")
	}
	if len(c.PublicOfferDirectories) < 1 || len(c.PublicOfferDirectories) > offerMaxDirs {
		return fmt.Errorf("GATEWAY_PUBLIC_OFFER_DIRECTORIES must list 1-%d https:// directory URLs", offerMaxDirs)
	}
	for _, d := range c.PublicOfferDirectories {
		if _, ok := validAdvertURL(d); !ok {
			return errors.New("GATEWAY_PUBLIC_OFFER_DIRECTORIES entries must be public https:// URLs without user info or fragment")
		}
	}
	for _, id := range c.PublicOfferDenylist {
		if !offerGWIDRe.MatchString(id) {
			return errors.New("GATEWAY_PUBLIC_OFFER_DENYLIST entries must be 40 lowercase hex gateway ids")
		}
	}
	if c.PublicOfferProbes < 1 || c.PublicOfferProbes > 10 || c.PublicOfferTop < 1 || c.PublicOfferTop > 10 {
		return errors.New("GATEWAY_PUBLIC_OFFER_PROBES and GATEWAY_PUBLIC_OFFER_TOP must be 1-10")
	}
	return nil
}

// ------------------------------------------------------------------ strict JSON (matches protocol/src)

func offerParseJSON(text string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	v, err := offerDecode(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func offerDecode(dec *json.Decoder, depth int) (any, error) {
	if depth > 6 {
		return nil, errors.New("too deep")
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		if x == '{' {
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				if _, dup := m[k]; dup {
					return nil, errors.New("duplicate key")
				}
				if m[k], err = offerDecode(dec, depth+1); err != nil {
					return nil, err
				}
			}
			_, err := dec.Token()
			return m, err
		}
		a := []any{}
		for dec.More() {
			e, err := offerDecode(dec, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, e)
		}
		_, err := dec.Token()
		return a, err
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil || n > 1<<53 || n < -(1<<53) {
			return nil, errors.New("only safe integers are allowed")
		}
		return n, nil
	default:
		return t, nil
	}
}

// ------------------------------------------------------------------ advert

var offerFields = map[string]bool{"v": true, "gateway_id": true, "public_key": true, "endpoints": true, "seq": true,
	"issued_at": true, "expires_at": true, "node_gateway_id": true, "node_public_key": true, "enrollment": true,
	"offers_public": true, "hub_url": true, "hub_public_key": true, "summary": true, "terms_url": true, "contact": true, "reach": true, "client_access": true, "offers": true, "tls_pin_sha256": true, "role": true, "open_slots": true, "sig": true}

// offerAdvert is the part of a verified advert the hub choice needs.
type offerAdvert struct {
	GatewayID, Probe, HubURL, HubKey string
	Seq                              int64
	// Relayed is true when the endpoints name the relay host (ADR-026). The hub choice skips such a gateway until
	// members can dial through a relay (phase 3 of docs/features/nat-traversal-design.md).
	Relayed bool
	// DevOrchestrator is true for a record with role "dev-orchestrator" (ADR-039): one developer's private hub, which
	// the hub choice never picks.
	DevOrchestrator bool
	key             ed25519.PublicKey
}

// offerReachOK checks the optional reach object with the node parsers' rules: relays and rendezvous (0-4 distinct
// public https URLs each, never a relay name) and optional stun (0-4 public host:port, 2026-12-07); at least one
// relay, or rendezvous services and STUN servers (a rendezvous-only advert) (CWE-20, CWE-918).
func offerReachOK(v any, urlOK func(string) bool) bool {
	m, ok := v.(map[string]any)
	_, hasStun := m["stun"]
	want := 2
	if hasStun {
		want = 3
	}
	if !ok || len(m) != want {
		return false
	}
	count := map[string]int{}
	for k, good := range map[string]func(string) bool{
		"relays":     func(u string) bool { return !isReachHost(u) && urlOK(u) },
		"rendezvous": func(u string) bool { return !isReachHost(u) && urlOK(u) },
		"stun":       validAdvertStun,
	} {
		if k == "stun" && !hasStun {
			continue
		}
		arr, ok := m[k].([]any)
		if !ok || len(arr) > 4 {
			return false
		}
		seen := map[string]bool{}
		for _, e := range arr {
			u, ok := e.(string)
			if !ok || seen[u] || !good(u) {
				return false
			}
			seen[u] = true
		}
		count[k] = len(arr)
	}
	return count["relays"] > 0 || (count["rendezvous"] > 0 && count["stun"] > 0)
}

// offerPinRe is the exact form of tls_pin_sha256 (ADR-037 P4): SHA-256 as 64 lowercase hex.
var offerPinRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// offerOffersOK checks the optional offers object (ADR-037 P3c, ADR-039 M0 sandbox_os); see advertOffersOK.
func offerOffersOK(v any) bool {
	_, ok := advertOffersOK(v)
	return ok
}

// offerClientOK checks the optional client_access object with the node parsers' rules (ADR-028 client side): exactly
// its seven keys, mode key|signup, URLs that pass urlOK and are never relay names (signup_url "" exactly for key,
// terms_url "" or set), 1-3 distinct known features, a boolean logs_prompts and retention_days 0-3650 (0 unlogged).
// The hub choice does not use the block; it only must not refuse a gateway that lists itself for users.
func offerClientOK(v any, urlOK func(string) bool) bool {
	m, isMap := v.(map[string]any)
	if !isMap || len(m) != 7 {
		return false
	}
	str := func(k string) (string, bool) { s, ok := m[k].(string); return s, ok }
	good := func(u string) bool { return u != "" && len(u) <= 256 && !isReachHost(u) && urlOK(u) }
	mode, ok := str("mode")
	if !ok || (mode != "key" && mode != "signup") {
		return false
	}
	if api, ok := str("api_url"); !ok || !good(api) {
		return false
	}
	signup, ok := str("signup_url")
	if !ok || (mode == "key" && signup != "") || (mode == "signup" && !good(signup)) {
		return false
	}
	if terms, ok := str("terms_url"); !ok || (terms != "" && !good(terms)) {
		return false
	}
	arr, isArr := m["features"].([]any)
	if !isArr || len(arr) < 1 || len(arr) > len(clientFeatureOrder) {
		return false
	}
	seen := map[string]bool{}
	for _, e := range arr {
		f, isStr := e.(string)
		known := false
		for _, k := range clientFeatureOrder {
			known = known || f == k
		}
		if !isStr || !known || seen[f] {
			return false
		}
		seen[f] = true
	}
	logs, ok := m["logs_prompts"].(bool)
	if !ok {
		return false
	}
	days, ok := offerInt(m, "retention_days")
	return ok && days <= 3650 && (logs || days == 0)
}

func offerInt(m map[string]any, k string) (int64, bool) {
	v, ok := m[k].(int64)
	return v, ok && v >= 0
}

func offerStr(m map[string]any, k string, max int) (string, bool) {
	s, ok := m[k].(string)
	if !ok || len(s) > max || strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", false
	}
	return s, true
}

func offerB64(s string, n int) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != n || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// verifyOfferAdvert checks one advert in the protocol's fixed order and returns it or a fixed reason.
// SECURITY: fails closed on every irregularity; the signature is checked before the time. allowPrivate is
// for tests only and is never reachable from configuration.
func verifyOfferAdvert(text string, now int64, allowPrivate bool) (*offerAdvert, string) {
	if len(text) > offerAdvertMax {
		return nil, "too_large"
	}
	raw, err := offerParseJSON(text)
	m, isMap := raw.(map[string]any)
	if err != nil || !isMap {
		return nil, "bad_json"
	}
	for k := range m {
		if !offerFields[k] {
			return nil, "bad_shape"
		}
	}
	if v, _ := m["v"].(int64); v != 1 {
		return nil, "bad_shape"
	}
	urlOK := func(u string) bool {
		if allowPrivate {
			return strings.HasPrefix(u, "https://") && len(u) <= 256
		}
		_, ok := validAdvertURL(u)
		return ok
	}
	ep, ok1 := m["endpoints"].(map[string]any)
	sm, ok2 := m["summary"].(map[string]any)
	if !ok1 || !ok2 || len(ep) != 3 {
		return nil, "bad_shape"
	}
	a := &offerAdvert{}
	_, hasReach := m["reach"]
	if hasReach && !offerReachOK(m["reach"], urlOK) {
		return nil, "bad_shape"
	}
	if cv, has := m["client_access"]; has && !offerClientOK(cv, urlOK) {
		return nil, "bad_shape"
	}
	if ov, has := m["offers"]; has && !offerOffersOK(ov) {
		return nil, "bad_shape"
	}
	// ADR-039 M0: role and open_slots (advert_role.go); a dev-orchestrator never becomes a federation hub.
	if orch, ok := advertRoleOK(m); !ok {
		return nil, "bad_shape"
	} else {
		a.DevOrchestrator = orch
	}
	if pv, has := m["tls_pin_sha256"]; has {
		// SECURITY: exactly 64 lowercase hex (ADR-037 P4, decentralized/protocol/src/advert.ts, CWE-20).
		if pin, ok := pv.(string); !ok || !offerPinRe.MatchString(pin) {
			return nil, "bad_shape"
		}
	}
	claimedID, _ := m["gateway_id"].(string) // checked against the key below
	for _, k := range []string{"api", "attach", "probe"} {
		s, _ := ep[k].(string)
		if isReachHost(s) {
			// SECURITY: a relay name only with relays listed and only for this advert's own id (CWE-345).
			u, err := url.Parse(s)
			if !hasReach || err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || len(s) > 256 ||
				u.Hostname() != claimedID+reachSuffix {
				return nil, "bad_endpoint"
			}
			a.Relayed = true
		} else if !urlOK(s) {
			return nil, "bad_endpoint"
		}
		if k == "probe" {
			a.Probe = s
		}
	}
	seq, o1 := offerInt(m, "seq")
	iat, o2 := offerInt(m, "issued_at")
	exp, o3 := offerInt(m, "expires_at")
	if !o1 || !o2 || !o3 {
		return nil, "bad_shape"
	}
	a.Seq = seq
	if exp <= iat || exp-iat > offerMaxLifetime {
		return nil, "bad_time"
	}
	if e, ok := offerStr(m, "enrollment", 16); !ok || (e != "closed" && e != "approval" && e != "open") {
		return nil, "bad_enrollment"
	}
	if s, ok := offerStr(m, "node_gateway_id", 64); !ok || !offerIDRe.MatchString(s) {
		return nil, "bad_shape"
	}
	if s, ok := offerStr(m, "node_public_key", 64); !ok || !offerHexKeyRe.MatchString(s) {
		return nil, "bad_shape"
	}
	offers, ok := m["offers_public"].(bool)
	if !ok {
		return nil, "bad_shape"
	}
	var ok4 bool
	if a.HubURL, ok4 = offerStr(m, "hub_url", 256); !ok4 {
		return nil, "bad_shape"
	}
	if a.HubKey, ok4 = offerStr(m, "hub_public_key", 64); !ok4 || (a.HubURL == "") != (a.HubKey == "") {
		return nil, "bad_shape"
	}
	if a.HubURL != "" && (!urlOK(a.HubURL) || isReachHost(a.HubURL) || !offerHexKeyRe.MatchString(a.HubKey)) {
		return nil, "bad_shape"
	}
	if offers != (a.HubURL != "") {
		return nil, "bad_shape" // offers_public must agree with the hub fields
	}
	models, ok := sm["models"].([]any)
	if !ok || len(models) > 64 {
		return nil, "bad_shape"
	}
	for _, e := range models {
		if s, ok := e.(string); !ok || len(s) > 128 {
			return nil, "bad_shape"
		}
	}
	nodes, ok := sm["nodes"].(map[string]any)
	if !ok {
		return nil, "bad_shape"
	}
	for _, k := range []string{"private", "trusted", "public"} {
		if _, ok := offerInt(nodes, k); !ok {
			return nil, "bad_shape"
		}
	}
	if _, ok := offerStr(sm, "region", 32); !ok {
		return nil, "bad_shape"
	}
	if t, ok := offerStr(m, "terms_url", 256); !ok || (t != "" && (!urlOK(t) || isReachHost(t))) {
		return nil, "bad_shape"
	}
	if _, ok := offerStr(m, "contact", 128); !ok {
		return nil, "bad_shape"
	}
	pkText, _ := m["public_key"].(string)
	pk, ok := offerB64(pkText, 32)
	if !ok {
		return nil, "bad_key"
	}
	a.key = ed25519.PublicKey(pk)
	sum := sha256.Sum256(pk)
	a.GatewayID, _ = m["gateway_id"].(string)
	if a.GatewayID != hex.EncodeToString(sum[:])[:40] {
		return nil, "bad_id"
	}
	sigText, _ := m["sig"].(string)
	sig, sok := offerB64(sigText, 64)
	delete(m, "sig")
	body, err := canonJSON(m)
	if !sok || err != nil || !ed25519.Verify(a.key, []byte(offerSigPrefix+body), sig) {
		return nil, "bad_signature"
	}
	if now+offerMaxSkew < iat {
		return nil, "bad_time"
	}
	if now >= exp {
		return nil, "expired"
	}
	return a, ""
}

// verifyOfferProbe is true only for a reply that echoes the nonce, names the gateway and verifies under the
// advertised key with a timestamp within 120 s of now.
func verifyOfferProbe(body []byte, nonce string, a *offerAdvert, now int64) bool {
	raw, err := offerParseJSON(string(body))
	m, ok := raw.(map[string]any)
	if err != nil || !ok {
		return false
	}
	ts, ok := m["ts"].(int64)
	if m["nonce"] != nonce || m["gateway_id"] != a.GatewayID || !ok || ts > now+offerMaxSkew || ts < now-offerMaxSkew {
		return false
	}
	sigText, _ := m["sig"].(string)
	sig, ok := offerB64(sigText, 64)
	return ok && ed25519.Verify(a.key, []byte(fmt.Sprintf("%s%s\n%d\n%s", offerProbePrefix, nonce, ts, a.GatewayID)), sig)
}

// ------------------------------------------------------------------ network

// offerClient builds the HTTP client for addresses that strangers name: discovery directories, hub adverts and probes,
// and for the operator's connectors. SECURITY: Dialer.Control sees the final resolved address, so a name that resolves
// to a private or metadata address is refused at connect time (netguard, CWE-918); redirects are never followed; TLS
// verification is the default (CWE-295). tlsCfg and allowPrivate are for tests only.
func offerClient(allowPrivate bool, tlsCfg *tls.Config) *http.Client {
	tr := &http.Transport{DialContext: publicDialer(5*time.Second, allowPrivate).DialContext, TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// publicDialer connects only to public addresses, or also to private ones with allowPrivate (tests only).
func publicDialer(wait time.Duration, allowPrivate bool) *net.Dialer {
	return &net.Dialer{Timeout: wait, Control: netguard.Control(func(ap netip.AddrPort) bool { return netguard.Allowed(ap.Addr(), allowPrivate) })}
}

func offerGet(ctx context.Context, c *http.Client, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("answer too large or unreadable")
	}
	return b, nil
}

func offerProbeMedian(ctx context.Context, c *http.Client, a *offerAdvert, n int, now func() time.Time) (float64, bool) {
	var rtts []float64
	for i := 0; i < n; i++ {
		nb := make([]byte, 16)
		if _, err := rand.Read(nb); err != nil {
			return 0, false
		}
		nonce := hex.EncodeToString(nb)
		start := time.Now()
		body, err := offerGet(ctx, c, a.Probe+"?nonce="+nonce, offerProbeMax)
		rtt := time.Since(start)
		if err != nil || !verifyOfferProbe(bytes.TrimSpace(body), nonce, a, now().Unix()) {
			return 0, false
		}
		rtts = append(rtts, float64(rtt.Microseconds())/1000)
	}
	sort.Float64s(rtts)
	return rtts[len(rtts)/2], true
}

// offerHub is one verified, probed hub candidate.
type offerHub struct {
	GatewayID string
	URL       string // member address, https, no trailing slash
	Key       string // hub command-signing public key, 64 hex
	MedianMS  float64
}

// rankOfferHubs fetches, verifies, filters and probes, and returns the candidates fastest first plus a
// reason per rejected id or directory (no record text). selfID and denylisted ids are skipped.
func rankOfferHubs(ctx context.Context, c *Config, selfID string, now func() time.Time, client *http.Client, allowPrivate bool) ([]offerHub, map[string]string) {
	rejected := map[string]string{}
	best := map[string]*offerAdvert{}
	for _, d := range c.PublicOfferDirectories {
		body, err := offerGet(ctx, client, strings.TrimRight(d, "/")+"/v1/adverts", offerListMax)
		if err != nil {
			rejected[d] = err.Error()
			continue
		}
		var list struct {
			Adverts []string `json:"adverts"`
		}
		if json.Unmarshal(body, &list) != nil || len(list.Adverts) > offerMaxAdverts {
			rejected[d] = "bad directory answer"
			continue
		}
		for _, text := range list.Adverts {
			a, code := verifyOfferAdvert(text, now().Unix(), allowPrivate)
			if a == nil {
				rejected["advert from "+d] = code
				continue
			}
			if a.DevOrchestrator {
				continue // ADR-039: a dev-orchestrator is never a federation hub
			}
			if cur := best[a.GatewayID]; cur == nil || a.Seq > cur.Seq {
				best[a.GatewayID] = a
			}
		}
	}
	deny := map[string]bool{selfID: selfID != ""}
	for _, id := range c.PublicOfferDenylist {
		deny[id] = true
	}
	var out []offerHub
	for id, a := range best {
		switch {
		case deny[id]:
			rejected[id] = "self or denylisted"
		case a.HubURL == "":
			rejected[id] = "offers no hub"
		case a.Relayed:
			rejected[id] = "reached through a relay (not supported for hubs yet)"
		default:
			ms, ok := offerProbeMedian(ctx, client, a, c.PublicOfferProbes, now)
			if !ok {
				rejected[id] = "probe failed"
				continue
			}
			out = append(out, offerHub{GatewayID: id, URL: strings.TrimRight(a.HubURL, "/"), Key: a.HubKey, MedianMS: ms})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MedianMS != out[j].MedianMS {
			return out[i].MedianMS < out[j].MedianMS
		}
		return out[i].GatewayID < out[j].GatewayID
	})
	return out, rejected
}

// pickOfferHub chooses one of the top fastest hubs uniformly at random (spreads load across the best
// few instead of piling every offering gateway on one hub). SECURITY: the random source is crypto/rand.
func pickOfferHub(ranked []offerHub, top int) (offerHub, bool) {
	if len(ranked) == 0 {
		return offerHub{}, false
	}
	if top > len(ranked) {
		top = len(ranked)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(top)))
	if err != nil {
		return ranked[0], true
	}
	return ranked[n.Int64()], true
}

// ------------------------------------------------------------------ the member's hub binding

// offerAvoid is how long a hub that failed is left out of the choice.
const offerAvoid = 10 * time.Minute

// offerSource is the discovery state of one offering member.
type offerSource struct {
	g            *Gateway
	client       *http.Client
	now          func() time.Time
	allowPrivate bool // tests only

	mu    sync.Mutex
	fails int
	avoid map[string]time.Time
}

func newOfferSource(g *Gateway) *offerSource {
	return &offerSource{g: g, client: offerClient(false, nil), now: time.Now, avoid: map[string]time.Time{}}
}

func (m *fedMember) hubBase() string {
	m.hubMu.RLock()
	defer m.hubMu.RUnlock()
	return m.base
}

func (m *fedMember) hubVerifier() *fedVerifier {
	m.hubMu.RLock()
	defer m.hubMu.RUnlock()
	return m.verifier
}

// bindHub runs discovery and binds the member to the chosen hub (address and pinned hub key).
// SECURITY: the key comes only from a verified advert signed by the hub's gateway; nothing else decides the hub.
func (m *fedMember) bindHub(ctx context.Context) error {
	o := m.offer
	selfID := ""
	if m.g.disc != nil {
		selfID = m.g.disc.id
	}
	ranked, _ := rankOfferHubs(ctx, &m.g.Cfg, selfID, o.now, o.client, o.allowPrivate)
	o.mu.Lock()
	var usable []offerHub
	for _, h := range ranked {
		if until, bad := o.avoid[h.GatewayID]; !bad || !o.now().Before(until) {
			usable = append(usable, h)
		}
	}
	o.mu.Unlock()
	h, ok := pickOfferHub(usable, m.g.Cfg.PublicOfferTop)
	if !ok {
		return errFed("no_hub_found")
	}
	v, err := newFedVerifier([]string{h.Key}, int(m.g.Cfg.MaxBodyBytes))
	if err != nil {
		return errFed("no_hub_found")
	}
	m.hubMu.Lock()
	m.base, m.verifier, m.hubGWID = h.URL, v, h.GatewayID
	m.hubMu.Unlock()
	m.audit("hub_chosen", "", "", Map{"gateway_id": h.GatewayID, "median_ms": int64(h.MedianMS)})
	return nil
}

// noteSuccess resets the failure count once the link is up.
func (m *fedMember) noteSuccess() {
	if m.offer == nil {
		return
	}
	m.mu.Lock()
	up := m.state == "connected"
	m.mu.Unlock()
	if up {
		m.offer.mu.Lock()
		m.offer.fails = 0
		m.offer.mu.Unlock()
	}
}

// noteFailure counts a failed round. A refusal or a changed hub id drops the hub at once; other errors
// drop it after offerMaxFails in a row. The dropped hub is avoided for offerAvoid so the next pick differs.
func (m *fedMember) noteFailure(code string) {
	o := m.offer
	if o == nil || m.hubBase() == "" {
		return
	}
	o.mu.Lock()
	o.fails++
	drop := o.fails >= offerMaxFails || code == "hub_id_changed" || code == "enrollment_refused" || code == "bad_hub_answer"
	if drop {
		o.fails = 0
	}
	o.mu.Unlock()
	if !drop {
		return
	}
	m.hubMu.Lock()
	gw := m.hubGWID
	m.base, m.verifier, m.hubGWID = "", nil, ""
	m.hubMu.Unlock()
	m.mu.Lock()
	m.hubID, m.session = "", ""
	m.mu.Unlock()
	o.mu.Lock()
	o.avoid[gw] = o.now().Add(offerAvoid)
	o.mu.Unlock()
	m.audit("hub_dropped", "", "", Map{"gateway_id": gw, "code": code})
}

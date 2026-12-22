package node

// discovery.go -- opt-in gateway discovery, node side, "suggest" mode (ADR-021, NODE-SPEC section 3.5,
// docs/features/node-discovery.md; phase 1d, Go node first).
//
// With config discovery="suggest" the node can, on request (p2pnode --discover), fetch signed gateway
// advertisements from the directories the operator listed, verify each one, measure the round trip itself
// with a signed probe, and print a ranked list. It never connects, never changes gateway_url, and never
// receives a token. Off by default.
//
// Inputs: directory answers and probe answers, both untrusted. Outputs: a ranked list for the operator.
// Security controls:
//   - every advertisement is verified (Ed25519 over canonical JSON, id derived from the key, seq and expiry,
//     https-only public endpoints, unknown fields refused): CWE-345, CWE-290, CWE-294, CWE-20;
//   - latency is measured here, never read from the advertisement; the probe answer must verify under the
//     advertised key and echo a fresh nonce (CWE-294, CWE-345);
//   - connections refuse loopback, private, link-local and metadata addresses AFTER name resolution, in the
//     dialer, so DNS rebinding cannot reach internal hosts (CWE-918); no redirects; size and time caps (CWE-400);
//   - denylist, region list and terms requirement are applied by the operator's config; gateways whose
//     enrollment is "closed" are not listed because the node has no token for them.
// Format source of truth: decentralized/protocol (TypeScript), checked by the shared vectors test.
// Dependencies: Go standard library and this module's netguard package (the address rule).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/lanfind"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

// OriginPublicNetwork is the command origin of a request that came from the public network.
const OriginPublicNetwork = "public_network"

// OriginMaster is the command origin of work sent by the P2P-AI master gateway (ADR-032); a node with
// serve_master false refuses it.
const OriginMaster = "master"

// originRefused reports whether this node's own opt-ins refuse a command of this origin: public_network needs
// serve_public_network, master needs serve_master. SECURITY: the node's own enforcement, independent of what the
// gateway filtered (CWE-636, NIST AC-3).
func (n *Node) originRefused(origin string) bool {
	return (origin == OriginPublicNetwork && !n.Cfg.ServePublicNetwork) || (origin == OriginMaster && !n.Cfg.ServeMaster)
}

const (
	adSigPrefix       = "P2PAD-V1\n"
	adProbePrefix     = "P2PPROBE-V1\n"
	adMaxBytes        = 4096
	adMaxLifetime     = 86400
	adMaxSkew         = 120
	discMaxDirs       = 8
	discMaxAdverts    = 500
	discMaxListBytes  = 2 << 20
	discProbeMaxBytes = 2048
)

// DiscoveryEntry is one verified, probed gateway in the ranked list.
type DiscoveryEntry struct {
	GatewayID  string   `json:"gateway_id"`
	API        string   `json:"api"`
	Attach     string   `json:"attach"`
	Enrollment string   `json:"enrollment"`
	Region     string   `json:"region"`
	TermsURL   string   `json:"terms_url"`
	Models     []string `json:"models"`
	MedianMS   float64  `json:"median_ms"`
	PublicKey  string   `json:"public_key"`
	// NodeGatewayID and NodePublicKey are what a node pins in gateway_id and gateway_public_key_hex to attach.
	NodeGatewayID string `json:"node_gateway_id"`
	NodePublicKey string `json:"node_public_key"`
	// OffersSandbox is the advert's signed offers.sandbox (ADR-037 P3c): the gateway runs tools itself.
	OffersSandbox bool `json:"offers_sandbox"`
	// TLSPin is the advert's signed tls_pin_sha256 (ADR-037 P4): SHA-256 of the gateway's TLS leaf, "" when absent.
	// A node that auto-joins puts it in tls.pin_sha256 so a gateway with its own private CA can still be checked.
	TLSPin string `json:"tls_pin_sha256"`
	// Relays are the advert's relay URLs (ADR-026) when the attach address is a relay name, else empty; a caller
	// such as the volunteer setup (--join auto) passes them on as the relays to dial through.
	Relays []string `json:"relays"`
	// Rendezvous are the advert's rendezvous URLs (ADR-026 phase 3b) when the attach address is a relay name, else
	// empty. Auto mode hands Relays and Rendezvous to the node's own reach dialer (ADR-026 phase 6, reach_client.go).
	Rendezvous []string `json:"rendezvous"`
	// STUN are the advert's STUN servers (2026-12-07) when the attach address is a relay name, else empty; a
	// rendezvous-only gateway (no relays) needs them, because the node then punches with no relay to fall back on.
	STUN []string `json:"stun"`
	// DevOrchestrator and OpenSlots (ADR-039 M5) are set only by DiscoverOrchestrators: the record's signed role and
	// free places per pool, and whether a directory said a signed-in person published it (OperatorVerified).
	DevOrchestrator  bool             `json:"dev_orchestrator,omitempty"`
	OpenSlots        map[string]int64 `json:"open_slots,omitempty"`
	OperatorVerified bool             `json:"operator_verified,omitempty"`
	// MasterSigned (ADR-039 follow-up): OperatorVerified came from a master-signed list (master_root_keys set).
	MasterSigned bool `json:"master_signed,omitempty"`
	// lan: the gateway answered on this LAN; Attach is the literal address the answer came from (discovery_lan.go).
	lan bool
}

// validateDiscoveryConfig checks the discovery keys. SECURITY: "auto" is refused until it exists, so a
// config written for a later version cannot silently do nothing or something else (CWE-1188).
func validateDiscoveryConfig(c Config) error {
	switch c.Discovery {
	case "off":
		// SECURITY: a filter that cannot apply is refused rather than ignored (CWE-1188).
		if c.DiscoveryWantSandbox {
			return cfgErr("discovery_want_sandbox needs discovery suggest or auto")
		}
		if c.DiscoveryLAN {
			return cfgErr("%s", errLANNeedsDiscovery.Error())
		}
		return nil
	case "suggest", "auto":
	default:
		return cfgErr("discovery must be off, suggest or auto")
	}
	// ADR-026 option B: with LAN discovery the directories may be empty (the LAN is then the only source).
	minDirs := 1
	if c.DiscoveryLAN {
		minDirs = 0
	}
	if len(c.DiscoveryDirectories) < minDirs || len(c.DiscoveryDirectories) > discMaxDirs {
		return cfgErr("discovery_directories must list %d-%d https URLs", minDirs, discMaxDirs)
	}
	for _, d := range c.DiscoveryDirectories {
		if _, ok := validAdURL(d, false); !ok {
			return cfgErr("discovery_directories entries must be public https URLs")
		}
	}
	if c.DiscoveryProbes < 1 || c.DiscoveryProbes > 10 {
		return cfgErr("discovery_probes must be 1-10")
	}
	for _, l := range append(append([]string{}, c.DiscoveryDenylist...), c.DiscoveryRegions...) {
		if l == "" || len(l) > 64 || strings.ContainsAny(l, "\x00\r\n\t") {
			return cfgErr("discovery_denylist and discovery_allow_regions entries must be short single-line text")
		}
	}
	return nil
}

// ------------------------------------------------------------------ canonical JSON (matches protocol/src/canonical.ts)

func canonJSON(v any) (string, error) {
	var b strings.Builder
	if err := canonWrite(&b, v, 0); err != nil {
		return "", err
	}
	return b.String(), nil
}

func canonWrite(b *strings.Builder, v any, depth int) error {
	if depth > 6 {
		return errors.New("too deep")
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case string:
		canonString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonWrite(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			canonString(b, k)
			b.WriteByte(':')
			if err := canonWrite(b, x[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported type %T", v)
	}
	return nil
}

// canonString escapes exactly like JavaScript's JSON.stringify.
func canonString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		case r == utf8.RuneError:
			b.WriteString("�")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// parseStrictJSON decodes text into generic values with integers as int64. It refuses floats, duplicate keys in
// one object, trailing data and nesting deeper than 6. SECURITY: a duplicate key is a signature-confusion vector
// (CWE-694); the token walk sees every key, which encoding/json would silently overwrite.
func parseStrictJSON(text string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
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
				if m[k], err = decodeValue(dec, depth+1); err != nil {
					return nil, err
				}
			}
			_, err := dec.Token()
			return m, err
		}
		a := []any{}
		for dec.More() {
			e, err := decodeValue(dec, depth+1)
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
		return t, nil // string, bool, nil
	}
}

// ------------------------------------------------------------------ endpoint rules (matches protocol/src/endpoint.ts)

// privateIP reports an IP address that an advert must not name. It is the form rule, kept equal to the TypeScript one so
// that both accept the same adverts; what a connection may reach is netguard's rule (discoveryClient, CWE-918).
func privateIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1]&0xc0 == 64 || ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 || ip4[0] == 198 && ip4[1]&0xfe == 18 || ip4[0] >= 240 {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// validAdURL accepts a https URL without user info or fragment whose host is not localhost, a private IP
// literal or an IPv6 literal. allowPrivate is for tests only (INSECURE, never reachable from config).
func validAdURL(raw string, allowPrivate bool) (string, bool) {
	if raw == "" || len(raw) > 256 || strings.ContainsAny(raw, " \t\r\n") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", false
	}
	if allowPrivate {
		return u.String(), true
	}
	h := strings.ToLower(u.Hostname())
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") || strings.Contains(raw, "[") {
		return "", false
	}
	if ip := net.ParseIP(h); ip != nil {
		if privateIP(ip) || ip.To4() == nil {
			return "", false
		}
	} else if strings.Trim(h, "0123456789.") == "" {
		return "", false
	}
	return u.String(), true
}

// ------------------------------------------------------------------ advertisement

var nodeIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type advert struct {
	GatewayID, PublicKey, Enrollment, Region, TermsURL string
	NodeGatewayID, NodePublicKey                       string
	HubURL, HubPublicKey                               string // "" when the gateway takes no public consumers
	// ADR-026 (2026-11-16): relays and rendezvous services of a gateway behind NAT; nil when the advert has no reach.
	Relays, Rendezvous []string
	// STUN is the advert's reach.stun (2026-12-07): host:port STUN servers a dialer asks for its own public address;
	// needed by a rendezvous-only advert (no relays). Empty when absent.
	STUN []string
	// ADR-028 client side (2026-11-17): the operator's signed statement that people may use this gateway as a
	// client; nil when the advert does not list the gateway for users.
	ClientAccess *clientAccess
	// OffersSandbox is the advert's signed offers.sandbox (ADR-037 P3c): the gateway runs its own sandbox. A hint for
	// choosing a gateway, never a right; false when the field is absent.
	OffersSandbox bool
	// TLSPin is the advert's signed tls_pin_sha256 (ADR-037 P4): SHA-256 (64 lowercase hex) of the DER leaf the
	// gateway serves; "" when absent. Signed, so a directory cannot swap it (CWE-345).
	TLSPin string
	// DevOrchestrator is true for a signed record with role "dev-orchestrator" (ADR-039): one developer's private hub.
	// Auto-join never picks it; helping one is an owner opt-in (a later phase).
	DevOrchestrator bool
	// OpenSlots is the signed open_slots object of a dev-orchestrator record (checked by advertRoleOK), else nil.
	OpenSlots map[string]int64
	// lan is set for an advert fetched from a LAN gateway (discovery_lan.go): the address it answered from. Never
	// parsed from the advert itself.
	lan                      lanfind.Found
	API, Attach, Probe       string
	Seq, IssuedAt, ExpiresAt int64
	Models                   []string
	key                      ed25519.PublicKey
}

var advertFields = map[string]bool{"v": true, "gateway_id": true, "public_key": true, "endpoints": true, "seq": true, "issued_at": true,
	"expires_at": true, "node_gateway_id": true, "node_public_key": true, "enrollment": true, "offers_public": true, "hub_url": true, "hub_public_key": true, "summary": true, "terms_url": true, "contact": true, "reach": true, "client_access": true, "offers": true, "tls_pin_sha256": true, "role": true, "open_slots": true, "sig": true}

// clientAccess is the optional client_access object (decentralized/protocol/src/advert.ts is the reference).
type clientAccess struct {
	Mode, APIURL, SignupURL, TermsURL string
	Features                          []string
	LogsPrompts                       bool
	RetentionDays                     int64
}

var clientFeatures = map[string]bool{"chat": true, "openai_api": true, "agent_runs": true}

// adClient parses client_access: exactly its seven keys, mode key|signup, public https URLs that are never relay
// names (signup_url "" for key and set for signup, terms_url "" or set), 1-3 distinct known features, a boolean
// logs_prompts and retention_days 0-3650 (0 when prompts are not logged).
// SECURITY: no private targets or relay names (CWE-918); unknown keys and values refused (CWE-20, CWE-451).
func adClient(v any, allowPrivate bool) (*clientAccess, bool) {
	m, isMap := v.(map[string]any)
	if !isMap || len(m) != 7 {
		return nil, false
	}
	url := func(k string, empty bool) (string, bool) {
		s, isStr := m[k].(string)
		if !isStr || (s == "" && empty) {
			return s, isStr && s == "" && empty
		}
		if len(s) > 256 || isReachHost(s) {
			return "", false
		}
		_, good := validAdURL(s, allowPrivate)
		return s, good
	}
	c := &clientAccess{}
	var ok bool
	if c.Mode, ok = m["mode"].(string); !ok || (c.Mode != "key" && c.Mode != "signup") {
		return nil, false
	}
	if c.APIURL, ok = url("api_url", false); !ok {
		return nil, false
	}
	if c.SignupURL, ok = url("signup_url", c.Mode == "key"); !ok || (c.Mode == "key") != (c.SignupURL == "") {
		return nil, false
	}
	if c.TermsURL, ok = url("terms_url", true); !ok {
		return nil, false
	}
	arr, isArr := m["features"].([]any)
	if !isArr || len(arr) < 1 || len(arr) > len(clientFeatures) {
		return nil, false
	}
	seen := map[string]bool{}
	for _, e := range arr {
		f, isStr := e.(string)
		if !isStr || !clientFeatures[f] || seen[f] {
			return nil, false
		}
		seen[f] = true
		c.Features = append(c.Features, f)
	}
	if c.LogsPrompts, ok = m["logs_prompts"].(bool); !ok {
		return nil, false
	}
	if c.RetentionDays, ok = adInt(m, "retention_days"); !ok || c.RetentionDays > 3650 || (!c.LogsPrompts && c.RetentionDays != 0) {
		return nil, false
	}
	return c, true
}

// reachSuffix is the relay name suffix (ADR-026): https://<gateway_id>.reach.p2p-ai.invalid/ means "through a relay".
const reachSuffix = ".reach.p2p-ai.invalid"

// isReachHost is true when the URL's host is a relay name of any gateway id.
func isReachHost(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.HasSuffix(strings.ToLower(u.Hostname()), reachSuffix)
}

// adEndpoint checks one endpoint: a normal public https URL, or, only when the advert lists relays, an https URL
// whose host is exactly this advert's relay name.
// SECURITY: a relay name for another gateway id, or any relay name without relays, is refused (CWE-345, CWE-601).
func adEndpoint(raw string, allowPrivate bool, gatewayID string, hasReach bool) (string, bool) {
	if !isReachHost(raw) {
		return validAdURL(raw, allowPrivate)
	}
	if !hasReach || raw == "" || len(raw) > 256 || strings.ContainsAny(raw, " \t\r\n") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Hostname() != gatewayID+reachSuffix {
		return "", false
	}
	return u.String(), true
}

// adReach checks the optional reach object, as decentralized/protocol/src/advert.ts checkReach: the keys relays and
// rendezvous (0-4 public https URLs each, distinct, never a relay name) and optionally stun (0-4 public host:port,
// distinct; 2026-12-07); at least one relay, or (a rendezvous-only advert) at least one rendezvous service and one
// STUN server, since a dialer without a relay must punch. SECURITY: allow-listed keys and formats (CWE-20, CWE-918).
func adReach(v any, allowPrivate bool) (relays, rendezvous, stun []string, ok bool) {
	m, isMap := v.(map[string]any)
	_, hasStun := m["stun"]
	want := 2
	if hasStun {
		want = 3
	}
	if !isMap || len(m) != want {
		return nil, nil, nil, false
	}
	list := func(k string, good func(string) bool) ([]string, bool) {
		arr, isArr := m[k].([]any)
		if !isArr || len(arr) > 4 {
			return nil, false
		}
		seen := map[string]bool{}
		out := []string{}
		for _, e := range arr {
			s, isStr := e.(string)
			if !isStr || seen[s] || !good(s) {
				return nil, false
			}
			seen[s] = true
			out = append(out, s)
		}
		return out, true
	}
	url := func(s string) bool {
		_, good := validAdURL(s, allowPrivate)
		return good && !isReachHost(s)
	}
	relays, ok1 := list("relays", url)
	rendezvous, ok2 := list("rendezvous", url)
	stun, ok3 := []string{}, true
	if hasStun {
		stun, ok3 = list("stun", func(s string) bool { return adStunServer(s, allowPrivate) })
	}
	if !ok1 || !ok2 || !ok3 || (len(relays) == 0 && (len(rendezvous) == 0 || len(stun) == 0)) {
		return nil, nil, nil, false
	}
	return relays, rendezvous, stun, true
}

// adStunRe is a STUN server as an advert lists it: host:port, the host a DNS name or an IPv4 address.
var adStunRe = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([0-9]{1,5})$`)

// adStunServer checks one advert STUN entry like decentralized/protocol/src/endpoint.ts validStunServer: the format
// above, a port 1-65535, and a host that is not private, local or an odd numeric form unless allowPrivate (tests).
func adStunServer(s string, allowPrivate bool) bool {
	mm := adStunRe.FindStringSubmatch(s)
	if len(s) > 260 || mm == nil {
		return false
	}
	if p, err := strconv.Atoi(mm[2]); err != nil || p < 1 || p > 65535 {
		return false
	}
	if allowPrivate {
		return true
	}
	// The endpoint rules decide the host (same private and odd-number checks as validAdURL).
	_, good := validAdURL("https://"+mm[1]+"/", false)
	return good
}

func adInt(m map[string]any, k string) (int64, bool) { v, ok := m[k].(int64); return v, ok && v >= 0 }

func adStr(m map[string]any, k string, max int) (string, bool) {
	s, ok := m[k].(string)
	if !ok || len(s) > max || strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", false
	}
	return s, true
}

// canonicalB64 decodes standard base64 and accepts only the canonical encoding of exactly n bytes.
func canonicalB64(s string, n int) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != n || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// verifyAdvert checks one advertisement text in the protocol's fixed order and returns it or an error code.
// SECURITY: fails closed on every irregularity; the signature is checked before the time (so "expired" cannot be
// probed without a valid signature).
func verifyAdvert(text string, now int64, allowPrivate bool) (*advert, string) {
	if len(text) > adMaxBytes {
		return nil, "too_large"
	}
	raw, err := parseStrictJSON(text)
	m, isMap := raw.(map[string]any)
	if err != nil || !isMap {
		return nil, "bad_json"
	}
	for k := range m {
		if !advertFields[k] {
			return nil, "bad_shape"
		}
	}
	a := &advert{}
	var ok bool
	if v, _ := m["v"].(int64); v != 1 {
		return nil, "bad_shape"
	}
	ep, ok1 := m["endpoints"].(map[string]any)
	sm, ok2 := m["summary"].(map[string]any)
	if !ok1 || !ok2 || len(ep) != 3 {
		return nil, "bad_shape"
	}
	_, hasReach := m["reach"]
	if hasReach {
		if a.Relays, a.Rendezvous, a.STUN, ok = adReach(m["reach"], allowPrivate); !ok {
			return nil, "bad_shape"
		}
	}
	if cv, has := m["client_access"]; has {
		if a.ClientAccess, ok = adClient(cv, allowPrivate); !ok {
			return nil, "bad_shape"
		}
	}
	if ov, has := m["offers"]; has {
		// SECURITY: {"sandbox": bool} plus optional sandbox_os (ADR-039 M0), as decentralized/protocol/src/advert.ts
		// checkOffers (advert_role.go, CWE-20).
		sb, ok := advertOffersOK(ov)
		if !ok {
			return nil, "bad_shape"
		}
		a.OffersSandbox = sb
	}
	// ADR-039 M0: role and open_slots (advert_role.go). A dev-orchestrator record is valid but never auto-joined.
	if orch, ok := advertRoleOK(m); !ok {
		return nil, "bad_shape"
	} else {
		a.DevOrchestrator = orch
		if orch {
			// advertRoleOK checked every key and value (closed key set, int64 within its cap), so a copy is enough.
			a.OpenSlots = map[string]int64{}
			for k, v := range m["open_slots"].(map[string]any) {
				a.OpenSlots[k] = v.(int64)
			}
		}
	}
	if pv, has := m["tls_pin_sha256"]; has {
		// SECURITY: exactly 64 lowercase hex (advert.ts, CWE-20); the pin is only as good as its exact form (CWE-295).
		pin, isStr := pv.(string)
		if !isStr || !hex64.MatchString(pin) {
			return nil, "bad_shape"
		}
		a.TLSPin = pin
	}
	claimedID, _ := m["gateway_id"].(string) // checked against the key below; a mismatch fails closed there
	for k, dst := range map[string]*string{"api": &a.API, "attach": &a.Attach, "probe": &a.Probe} {
		s, _ := ep[k].(string)
		if *dst, ok = adEndpoint(s, allowPrivate, claimedID, hasReach); !ok {
			return nil, "bad_endpoint"
		}
	}
	var o1, o2, o3 bool
	a.Seq, o1 = adInt(m, "seq")
	a.IssuedAt, o2 = adInt(m, "issued_at")
	a.ExpiresAt, o3 = adInt(m, "expires_at")
	if !o1 || !o2 || !o3 {
		return nil, "bad_shape"
	}
	if a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > adMaxLifetime {
		return nil, "bad_time"
	}
	if a.Enrollment, ok = adStr(m, "enrollment", 16); !ok || (a.Enrollment != "closed" && a.Enrollment != "approval" && a.Enrollment != "open") {
		return nil, "bad_enrollment"
	}
	// SECURITY: the node-attach identity the node would pin; strict forms so nothing odd reaches a config file.
	if a.NodeGatewayID, ok = adStr(m, "node_gateway_id", 64); !ok || !nodeIDRe.MatchString(a.NodeGatewayID) {
		return nil, "bad_shape"
	}
	if a.NodePublicKey, ok = adStr(m, "node_public_key", 64); !ok || !hex64.MatchString(a.NodePublicKey) {
		return nil, "bad_shape"
	}
	if _, ok := m["offers_public"].(bool); !ok {
		return nil, "bad_shape"
	}
	// SECURITY: the hub address and key are both set or both empty; a set address passes the same URL rules as every endpoint.
	if a.HubURL, ok = adStr(m, "hub_url", 256); !ok {
		return nil, "bad_shape"
	}
	if a.HubPublicKey, ok = adStr(m, "hub_public_key", 64); !ok || (a.HubURL == "") != (a.HubPublicKey == "") {
		return nil, "bad_shape"
	}
	if a.HubURL != "" {
		if _, ok := validAdURL(a.HubURL, allowPrivate); !ok || isReachHost(a.HubURL) || !hex64.MatchString(a.HubPublicKey) {
			return nil, "bad_shape"
		}
	}
	models, ok := sm["models"].([]any)
	if !ok || len(models) > 64 {
		return nil, "bad_shape"
	}
	for _, e := range models {
		s, ok := e.(string)
		if !ok || len(s) > 128 {
			return nil, "bad_shape"
		}
		a.Models = append(a.Models, s)
	}
	nodes, ok := sm["nodes"].(map[string]any)
	if !ok {
		return nil, "bad_shape"
	}
	for _, k := range []string{"private", "trusted", "public"} {
		if _, ok := adInt(nodes, k); !ok {
			return nil, "bad_shape"
		}
	}
	if a.Region, ok = adStr(sm, "region", 32); !ok {
		return nil, "bad_shape"
	}
	if a.TermsURL, ok = adStr(m, "terms_url", 256); !ok {
		return nil, "bad_shape"
	}
	if a.TermsURL != "" {
		if _, ok := validAdURL(a.TermsURL, allowPrivate); !ok || isReachHost(a.TermsURL) {
			return nil, "bad_shape"
		}
	}
	if _, ok := adStr(m, "contact", 128); !ok {
		return nil, "bad_shape"
	}
	a.PublicKey, _ = m["public_key"].(string)
	pk, ok := canonicalB64(a.PublicKey, 32)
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
	sig, ok := canonicalB64(sigText, 64)
	delete(m, "sig")
	body, err := canonJSON(m)
	if !ok || err != nil || !ed25519.Verify(a.key, []byte(adSigPrefix+body), sig) {
		return nil, "bad_signature"
	}
	if now+adMaxSkew < a.IssuedAt {
		return nil, "bad_time"
	}
	if now >= a.ExpiresAt {
		return nil, "expired"
	}
	return a, ""
}

// verifyProbeReply is true only for a reply that echoes the nonce, names the gateway and verifies under the
// advertised key with a timestamp within 120 s of now.
func verifyProbeReply(body []byte, nonce string, a *advert, now int64) bool {
	raw, err := parseStrictJSON(string(body))
	m, ok := raw.(map[string]any)
	if err != nil || !ok {
		return false
	}
	ts, ok := m["ts"].(int64)
	if m["nonce"] != nonce || m["gateway_id"] != a.GatewayID || !ok || ts > now+adMaxSkew || ts < now-adMaxSkew {
		return false
	}
	sigText, _ := m["sig"].(string)
	sig, ok := canonicalB64(sigText, 64)
	return ok && ed25519.Verify(a.key, []byte(fmt.Sprintf("%s%s\n%d\n%s", adProbePrefix, nonce, ts, a.GatewayID)), sig)
}

// ------------------------------------------------------------------ network

// discoveryClient builds the HTTP client. SECURITY: Dialer.Control sees the final resolved address, so a name
// that resolves to a private or metadata address is refused at connect time (netguard; DNS rebinding, CWE-918);
// redirects are never followed; TLS verification is the default (CWE-295).
func discoveryClient(allowPrivate bool, tlsCfg *tls.Config) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: netguard.Control(func(ap netip.AddrPort) bool {
		return netguard.Allowed(ap.Addr(), allowPrivate)
	})}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg // tests only: trust the test server's certificate
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// relaysFor returns the advert's relays when its attach address is a relay name, else an empty list (never nil, so
// the JSON shows []). The relay URLs passed the same endpoint rules as the advert (adReach).
func relaysFor(a *advert) []string {
	if isReachHost(a.Attach) {
		return append([]string{}, a.Relays...)
	}
	return []string{}
}

// rendezvousFor is relaysFor for the advert's rendezvous services.
func rendezvousFor(a *advert) []string {
	if isReachHost(a.Attach) {
		return append([]string{}, a.Rendezvous...)
	}
	return []string{}
}

// stunFor returns the advert's STUN servers when its attach address is a relay name, else an empty list.
func stunFor(a *advert) []string {
	if isReachHost(a.Attach) {
		return append([]string{}, a.STUN...)
	}
	return []string{}
}

// discoveryRelayRoots is the CA pool for relays during discovery probes; nil = the system roots. Tests only.
var discoveryRelayRoots *x509.CertPool

// relayProbeClient returns c unchanged for an advert whose probe URL is a normal host, else a copy whose connections
// go through the advert's own relays (ADR-026 phase 6): a gateway behind NAT names its probe URL with its relay host,
// which no resolver answers, so before this such gateways always failed the probe and auto mode never picked them.
// ok is false when the advert has no usable relay (the probe then fails as before).
// SECURITY: only the advert's signed relays (adReach, CWE-345), only to this advert's own relay name
// (reach.Dialer refuses any other host, CWE-441); TLS to the relay verified (CWE-295) and the gateway's own TLS,
// with the advert's pin, inside it; punching off for probes (no UDP sockets for a few small requests). requirePQ is the
// node's reach.require_post_quantum (SHP-N3).
func relayProbeClient(c *http.Client, a *advert, allowPrivate, requirePQ bool) (*http.Client, bool) {
	if !isReachHost(a.Probe) {
		return c, true
	}
	tr, ok := c.Transport.(*http.Transport)
	// A rendezvous-only advert (2026-12-07) has no relay: the probe then punches, with the advert's STUN servers.
	if !ok || (len(a.Relays) == 0 && (len(a.Rendezvous) == 0 || len(a.STUN) == 0)) {
		return c, false
	}
	d, err := probeReach(a.Relays, a.Rendezvous, a.STUN, allowPrivate, requirePQ)
	if err != nil {
		return c, false
	}
	d.RootCAs = discoveryRelayRoots
	t2 := tr.Clone()
	t2.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) { return d.DialContext(ctx, addr) }
	c2 := *c
	c2.Transport = t2
	return &c2, true
}

// pinnedProbeClient returns c unchanged for an advert without a pin, else a copy whose TLS trusts only the leaf with
// that SHA-256 (ADR-037 P4): the same check the node uses when it joins, so a gateway with its own private CA can be
// probed, and a probe answered by any other certificate fails. The dialer (address policy), timeouts and redirect
// rule are kept. SECURITY: the pin comes from the verified, signed advert (CWE-345, CWE-295); a client whose
// transport is not an *http.Transport is returned unchanged and so keeps full chain verification.
func pinnedProbeClient(c *http.Client, pin string) *http.Client {
	tr, ok := c.Transport.(*http.Transport)
	if pin == "" || !ok {
		return c
	}
	t2 := tr.Clone()
	var certs []tls.Certificate
	if tr.TLSClientConfig != nil {
		certs = tr.TLSClientConfig.Certificates
	}
	t2.TLSClientConfig = pinOnlyTLS([]string{pin}, certs)
	c2 := *c
	c2.Transport = t2
	return &c2
}

func getLimited(ctx context.Context, c *http.Client, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if errors.Is(err, reach.ErrPostQuantumRequired) {
		return nil, reach.ErrPostQuantumRequired // SHP-N3: a fixed text, so the reason survives for probeMedian
	}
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

// Discover fetches, verifies, filters and probes, and returns the ranked list (best latency first) plus a
// reason per rejected gateway id or directory (never record text). It never connects to a gateway for work.
func Discover(ctx context.Context, cfg Config, now func() time.Time, client *http.Client, allowPrivate bool) ([]DiscoveryEntry, map[string]string) {
	rejected := map[string]string{}
	if cfg.Discovery != "suggest" && cfg.Discovery != "auto" {
		rejected["discovery"] = "off"
		return nil, rejected
	}
	if client == nil {
		client = discoveryClient(allowPrivate, nil)
	}
	best, _, _ := fetchAdverts(ctx, cfg, now, client, allowPrivate, false, rejected)
	// ADR-026 option B: gateways on this LAN, checked by their signed advert and pin (discovery_lan.go). A LAN copy
	// replaces the directory copy of the same gateway, so the node joins it directly on the LAN.
	if cfg.DiscoveryLAN {
		for id, a := range lanAdverts(ctx, now, rejected) {
			best[id] = a
		}
	}
	var out []DiscoveryEntry
	for id, a := range best {
		switch {
		case contains(cfg.DiscoveryDenylist, id):
			rejected[id] = "denylisted"
		case a.DevOrchestrator:
			// ADR-039: a dev-orchestrator is not a gateway; a node joins one only when its owner opts in.
			rejected[id] = "dev-orchestrator (opt-in only)"
		case a.Enrollment == "closed":
			rejected[id] = "enrollment closed (no token)"
		case len(cfg.DiscoveryRegions) > 0 && !contains(cfg.DiscoveryRegions, a.Region):
			rejected[id] = "region not allowed"
		case cfg.DiscoveryRequireTerms && a.TermsURL == "":
			rejected[id] = "no terms published"
		case limitsReach(cfg.ReachMode) && relayOnlyAdvert(a):
			// PRC-B-38: reach_mode public/off allows no relayed or punched path (reach_mode.go, NIST CM-7).
			rejected[id] = "reached only through a relay (reach_mode " + cfg.ReachMode + ")"
		case cfg.DiscoveryWantSandbox && !a.OffersSandbox:
			// ADR-037 P4: the operator asked for a gateway that runs tools itself; offers.sandbox is signed with
			// the advert (verifyAdvert), so a directory cannot add it (CWE-345).
			rejected[id] = "no sandbox offered"
		default:
			pc, ok := relayProbeClient(client, a, allowPrivate, cfg.Reach.RequirePostQuantum)
			if a.lan.IP != nil {
				pc, ok = lanProbeClient(a), true
			}
			ms, why := 0.0, probeFailed
			if ok {
				ms, why = probeMedian(ctx, pc, a, cfg.DiscoveryProbes, cfg.Reach.RequirePostQuantum, now)
			}
			if why != "" {
				rejected[id] = why
				continue
			}
			out = append(out, DiscoveryEntry{GatewayID: id, API: a.API, Attach: a.Attach, Enrollment: a.Enrollment, Region: a.Region,
				TermsURL: a.TermsURL, Models: a.Models, MedianMS: ms, PublicKey: a.PublicKey,
				NodeGatewayID: a.NodeGatewayID, NodePublicKey: a.NodePublicKey, OffersSandbox: a.OffersSandbox, TLSPin: a.TLSPin, Relays: relaysFor(a), Rendezvous: rendezvousFor(a), STUN: stunFor(a),
				lan: a.lan.IP != nil})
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

// fetchAdverts reads every directory's list, verifies each record (signature before anything else) and keeps the
// newest record per gateway id. With wantVerified (Dev-Orchestrator discovery only), verified holds the ids that count as published by a signed-in person (ADR-039 M5):
//   - with master_root_keys: only ids named in a master-signed GET /v1/adverts/verified list (master_list.go);
//     signed tells the caller so;
//   - without: ids at least one directory named in its unsigned operator_verified field (the directory's own word).
//
// Reasons for refused directories and records go into rejected (never record text).
// Security: bounded answer size and count (CWE-400); only records that pass verifyAdvert are kept (CWE-345); a
// verified id that matches no verified record is ignored, and the list is capped like the adverts. With root keys
// pinned the unsigned field is ignored entirely, so a hostile directory or a TLS-intercepting middlebox cannot mark
// a hub as verified (CWE-345, closing the M5 accepted risk).
func fetchAdverts(ctx context.Context, cfg Config, now func() time.Time, client *http.Client, allowPrivate, wantVerified bool,
	rejected map[string]string) (map[string]*advert, map[string]bool, bool) {
	best := map[string]*advert{}
	verified := map[string]bool{}
	// Config validation already refused malformed keys; an error here means none are usable (fail closed below).
	roots, rootErr := parseMasterRootKeys(cfg.MasterRootKeys)
	signed := len(cfg.MasterRootKeys) > 0
	for _, d := range cfg.DiscoveryDirectories {
		body, err := getLimited(ctx, client, strings.TrimRight(d, "/")+"/v1/adverts", discMaxListBytes)
		if err != nil {
			rejected[d] = err.Error()
			continue
		}
		var list struct {
			Adverts          []string `json:"adverts"`
			OperatorVerified []string `json:"operator_verified"`
		}
		if json.Unmarshal(body, &list) != nil || len(list.Adverts) > discMaxAdverts || len(list.OperatorVerified) > discMaxAdverts {
			rejected[d] = "bad directory answer"
			continue
		}
		for _, text := range list.Adverts {
			a, code := verifyAdvert(text, now().Unix(), allowPrivate)
			if a == nil {
				rejected["advert from "+d] = code // no record text, no unverified id
				continue
			}
			if cur := best[a.GatewayID]; cur == nil || a.Seq > cur.Seq {
				best[a.GatewayID] = a
			}
		}
		if !wantVerified {
			continue
		}
		if signed {
			// SECURITY: only the master's signature counts (CWE-345); the unsigned field is not read.
			if rootErr != nil {
				rejected[d+" verified list"] = "bad master_root_keys"
				continue
			}
			vb, err := getLimited(ctx, client, strings.TrimRight(d, "/")+"/v1/adverts/verified", discMaxListBytes)
			if err != nil {
				rejected[d+" verified list"] = err.Error()
				continue
			}
			ids, code := verifiedFromMaster(vb, roots, now().Unix())
			if code != "" {
				rejected[d+" verified list"] = code
				continue
			}
			for id := range ids {
				verified[id] = true
			}
			continue
		}
		for _, id := range list.OperatorVerified {
			if advertIDRe.MatchString(id) {
				verified[id] = true
			}
		}
	}
	return best, verified, signed
}

// advertIDRe is the exact form of an advert's gateway id (40 lowercase hex).
var advertIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// orchFits reports whether a Dev-Orchestrator's open places fit what this node offers (ADR-039 M5): a free model
// place in any pool for a node that serves models, a free tools place for one that runs tools. The hub measures the
// node again before any model place is used (M3c), so this only avoids asking hubs that are full.
func orchFits(role string, slots map[string]int64) bool {
	models, tools := int64(0), int64(0)
	for k, v := range slots {
		switch {
		case strings.HasPrefix(k, "tools_"):
			tools += v
		case strings.HasPrefix(k, "swarm_"):
			// part of its Nexus pool, already counted there
		default:
			models += v
		}
	}
	switch role {
	case RoleTools:
		return tools > 0
	case RoleModels:
		return models > 0
	default:
		return models > 0 || tools > 0
	}
}

// DiscoverOrchestrators is Discover for Dev-Orchestrators (ADR-039 M5): it keeps only signed dev-orchestrator
// records with an open place this node fits, that a directory names as published by a signed-in person (unless
// help_dev_allow_unverified), and that answer the signed probe; best latency first. It needs help_dev_orchestrators
// "auto": a node helps a hub it did not pick by file only when its owner opted in to that.
// Security: the same verification and probe as Discover (CWE-345); the denylist holds the hubs and gateways the
// node already serves, so no upstream is joined twice (CWE-770); nothing is joined here.
func DiscoverOrchestrators(ctx context.Context, cfg Config, now func() time.Time, client *http.Client, allowPrivate bool) ([]DiscoveryEntry, map[string]string) {
	rejected := map[string]string{}
	if cfg.HelpDevOrchestrators != HelpDevAuto {
		rejected["help_dev_orchestrators"] = "not auto"
		return nil, rejected
	}
	if client == nil {
		client = discoveryClient(allowPrivate, nil)
	}
	best, verified, signed := fetchAdverts(ctx, cfg, now, client, allowPrivate, true, rejected)
	var out []DiscoveryEntry
	for id, a := range best {
		switch {
		case !a.DevOrchestrator:
			continue // a plain gateway: Discover's business
		case contains(cfg.DiscoveryDenylist, id):
			rejected[id] = "denylisted"
		case !verified[id] && !cfg.HelpDevAllowUnverified:
			// SECURITY (choice O5): only hubs a signed-in person stands behind, unless the owner lifted it (NIST IA-2).
			rejected[id] = "not account-verified"
		case !orchFits(cfg.Role, a.OpenSlots):
			rejected[id] = "no open place for this node"
		default:
			ms, why := probeMedian(ctx, client, a, cfg.DiscoveryProbes, cfg.Reach.RequirePostQuantum, now)
			if why != "" {
				rejected[id] = why
				continue
			}
			out = append(out, DiscoveryEntry{GatewayID: id, API: a.API, Attach: a.Attach, Enrollment: a.Enrollment, Region: a.Region,
				TermsURL: a.TermsURL, Models: a.Models, MedianMS: ms, PublicKey: a.PublicKey,
				NodeGatewayID: a.NodeGatewayID, NodePublicKey: a.NodePublicKey, TLSPin: a.TLSPin, Relays: relaysFor(a),
				// ADR-039 follow-up: a hub behind NAT may be reachable by rendezvous only (setup.sh then needs STUN).
				Rendezvous: rendezvousFor(a), STUN: stunFor(a),
				DevOrchestrator: true, OpenSlots: a.OpenSlots, OperatorVerified: verified[id],
				MasterSigned: signed && verified[id]})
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

// PickOrchestrator runs DiscoverOrchestrators and returns the best hub as a config for it (attach URL, node id, key
// and the signed certificate pin), the same way ReselectAuto fills a picked gateway. Errors when none qualifies.
func PickOrchestrator(ctx context.Context, cfg Config, now func() time.Time, client *http.Client, allowPrivate bool) (Config, DiscoveryEntry, error) {
	list, _ := DiscoverOrchestrators(ctx, cfg, now, client, allowPrivate)
	if len(list) == 0 {
		return cfg, DiscoveryEntry{}, errors.New("no Dev-Orchestrator with an open place qualified")
	}
	pick := list[0]
	cfg.GatewayURL = strings.TrimRight(pick.Attach, "/")
	cfg.GatewayID = pick.NodeGatewayID
	cfg.GatewayPublicKeyHex = pick.NodePublicKey
	cfg.TLS.PinSHA256, cfg.TLS.PinOnly = pick.TLSPin, pick.TLSPin != ""
	if !hex64.MatchString(cfg.GatewayPublicKeyHex) || !nodeIDRe.MatchString(cfg.GatewayID) {
		return cfg, DiscoveryEntry{}, errors.New("advertised identity is malformed")
	}
	return cfg, pick, nil
}

// JoinPickOrchLines is JoinPickLines for a picked Dev-Orchestrator, with a last line role=dev-orchestrator so the
// setup files it as that kind (ADR-039 M5). Same strict checks. A hub behind NAT is printed with its relays and
// rendezvous like any pick (ADR-039 follow-up); the caller decides whether it may use a punch-only one (PunchOnly).
func JoinPickOrchLines(cfg Config, pick DiscoveryEntry) (string, error) {
	s, err := JoinPickLines(cfg, pick)
	if err != nil {
		return "", err
	}
	return s + "role=dev-orchestrator\n", nil
}

// The two reasons a probe gives for rejecting a gateway. Only the first counts against its history (record): the second
// is a rule of this node, not a fault of the gateway.
const (
	probeFailed        = "probe failed"
	probeNoPostQuantum = "no post-quantum key exchange (reach.require_post_quantum)"
)

// probeMedian sends n probes with fresh nonces, times each round trip itself and returns the median in
// milliseconds. One bad or missing answer fails the gateway; why is then the reason (probeFailed or
// probeNoPostQuantum), else empty. requirePQ is the node's reach.require_post_quantum: the probe refuses what the join
// would refuse, so auto mode cannot pick a gateway it can never use (SHP-N3, key_exchange.go).
func probeMedian(ctx context.Context, c *http.Client, a *advert, n int, requirePQ bool, now func() time.Time) (ms float64, why string) {
	pc := probeKeyExchange(pinnedProbeClient(c, a.TLSPin), isReachHost(a.Probe) && a.lan.IP == nil, requirePQ)
	var rtts []float64
	for i := 0; i < n; i++ {
		nb := make([]byte, 16)
		if _, err := rand.Read(nb); err != nil {
			return 0, probeFailed
		}
		nonce := hex.EncodeToString(nb)
		start := time.Now()
		body, err := getLimited(ctx, pc, a.Probe+"?nonce="+nonce, discProbeMaxBytes)
		rtt := time.Since(start)
		if errors.Is(err, reach.ErrPostQuantumRequired) {
			return 0, probeNoPostQuantum
		}
		if err != nil || !verifyProbeReply(bytes.TrimSpace(body), nonce, a, now().Unix()) {
			return 0, probeFailed
		}
		rtts = append(rtts, float64(rtt.Microseconds())/1000)
	}
	sort.Float64s(rtts)
	return rtts[len(rtts)/2], ""
}

// ------------------------------------------------------------------ selection (the rule auto mode will use)

// Hysteresis defaults: a node moves to another gateway only when it is at least 20 ms and 25 % faster, so it does
// not flap between gateways whose latency is close or noisy.
const (
	switchMinGainMS  = 20.0
	switchMinGainPct = 0.25
)

// selectGateway returns the gateway to use from a ranked list (best first) and whether there is one.
// currentID is the gateway in use ("" for none). The current gateway is kept unless it is gone from the list
// (failed a check or probe) or the best one beats it by switchMinGainMS and switchMinGainPct. Pure and
// deterministic so it can be tested without a network. SECURITY: never invents a gateway; only entries that already
// passed verification, filters and probes are in the list (CWE-345).
func selectGateway(currentID string, ranked []DiscoveryEntry) (DiscoveryEntry, bool) {
	if len(ranked) == 0 {
		return DiscoveryEntry{}, false
	}
	best := ranked[0]
	for _, e := range ranked {
		if e.GatewayID != currentID {
			continue
		}
		gain := e.MedianMS - best.MedianMS
		if best.GatewayID != currentID && gain >= switchMinGainMS && gain >= e.MedianMS*switchMinGainPct {
			return best, true
		}
		return e, true
	}
	return best, true
}

// Reputation for re-selection (docs/features/node-discovery.md, "Reputation"): the probe outcome of the last historyRounds discovery rounds per
// gateway, kept in this process only. A node switches only to a gateway that answered in at least the last 2 rounds and
// failed none of the last historyRounds, so one lucky fast answer from a new or flapping gateway does not move it.
// SECURITY: measured by this node, never taken from an advert (CWE-345); bounded to historyMaxGateways (CWE-770).
const (
	historyRounds      = 4
	historyMaxGateways = 256
)

// GatewayHistory holds per-gateway outcomes ("1" answered, "0" probe failed), oldest first, safe for concurrent use.
type GatewayHistory struct {
	mu    sync.Mutex
	out   map[string]string
	order []string // insertion order; the oldest-touched gateway is dropped first when full
}

// NewGatewayHistory returns an empty store.
func NewGatewayHistory() *GatewayHistory { return &GatewayHistory{out: map[string]string{}} }

// defaultHistory is the store ReselectAuto uses: one per process, like the watcher that calls it.
var defaultHistory = NewGatewayHistory()

// record appends this round's outcome: "1" for each verified, probed open gateway and "0" for each probe failure.
func (h *GatewayHistory) record(open []DiscoveryEntry, rejected map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	add := func(id, v string) {
		for i, o := range h.order {
			if o == id {
				h.order = append(h.order[:i], h.order[i+1:]...)
				break
			}
		}
		h.order = append(h.order, id)
		x := h.out[id] + v
		if len(x) > historyRounds {
			x = x[len(x)-historyRounds:]
		}
		h.out[id] = x
	}
	for _, e := range open {
		add(e.GatewayID, "1")
	}
	ids := make([]string, 0, len(rejected))
	for id, why := range rejected {
		if why == probeFailed {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids) // deterministic order
	for _, id := range ids {
		add(id, "0")
	}
	for len(h.order) > historyMaxGateways {
		delete(h.out, h.order[0])
		h.order = h.order[1:]
	}
}

// proven reports whether a gateway answered in at least the last 2 rounds and failed none of the recorded ones.
func (h *GatewayHistory) proven(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	x := h.out[id]
	return len(x) >= 2 && !strings.Contains(x, "0")
}

// switchCandidates returns the open gateways re-selection may choose from, best first: with the current gateway still
// listed, it plus the proven others; without it, the proven ones, or every open one when none is proven yet.
func switchCandidates(currentID string, open []DiscoveryEntry, h *GatewayHistory) []DiscoveryEntry {
	listed := false
	for _, e := range open {
		listed = listed || e.GatewayID == currentID
	}
	var out []DiscoveryEntry
	for _, e := range open {
		if (listed && e.GatewayID == currentID) || h.proven(e.GatewayID) {
			out = append(out, e)
		}
	}
	if !listed && len(out) == 0 {
		return open
	}
	return out
}

// ResolveAuto turns config discovery="auto" into a connectable config: it runs Discover, keeps only gateways whose
// enrollment is "open" (the only mode that takes a node without a token), picks the lowest measured latency with
// selectGateway and fills gateway_url, gateway_id and gateway_public_key_hex from that verified advert. The node never
// receives a token for a discovered gateway, so it joins at the public trust level only (docs/features/node-discovery.md).
// SECURITY: only entries that passed every advert and probe check can be chosen (CWE-345); the attach URL is https by the
// advert rules (CWE-319); the result is validated like a hand-written config; nothing is chosen when no gateway qualifies.
func ResolveAuto(ctx context.Context, cfg Config, now func() time.Time, client *http.Client, allowPrivate bool) (Config, DiscoveryEntry, error) {
	c, e, _, err := ReselectAuto(ctx, cfg, "", now, client, allowPrivate)
	return c, e, err
}

// ReselectAuto is ResolveAuto for a node that is already joined to the gateway with advert id currentID ("" = none yet).
// It returns changed=true only when the best open gateway beats the current one by the hysteresis rule (at least 20 ms and
// 25 % faster) or the current one left the verified open list; otherwise the entry returned is the current gateway and
// the config is unchanged, so a node does not flap between close gateways. When discovery finds nothing (a directory is
// down) it returns an error and the caller keeps the current gateway.
func ReselectAuto(ctx context.Context, cfg Config, currentID string, now func() time.Time, client *http.Client, allowPrivate bool) (Config, DiscoveryEntry, bool, error) {
	return ReselectAutoWith(ctx, cfg, currentID, now, client, allowPrivate, defaultHistory)
}

// ReselectAutoWith is ReselectAuto with an explicit history store (tests, or a caller that keeps its own). Only a gateway
// that answered in at least the last 2 rounds and failed none of the last 4 can be switched to.
func ReselectAutoWith(ctx context.Context, cfg Config, currentID string, now func() time.Time, client *http.Client, allowPrivate bool, h *GatewayHistory) (Config, DiscoveryEntry, bool, error) {
	if cfg.Discovery != "auto" {
		return cfg, DiscoveryEntry{}, false, errors.New("discovery is not auto")
	}
	list, rejected := Discover(ctx, cfg, now, client, allowPrivate)
	var open []DiscoveryEntry
	for _, e := range list {
		if e.Enrollment == "open" {
			open = append(open, e)
		}
	}
	h.record(open, rejected)
	pick, ok := selectGateway(currentID, switchCandidates(currentID, open, h))
	if !ok {
		return cfg, DiscoveryEntry{}, false, errors.New("no open gateway found")
	}
	// ADR-037 P4: the same gateway with a new certificate pin (it renewed its certificate) counts as a change, so the
	// node rejoins with the new pin instead of failing every handshake on the old one.
	if currentID != "" && pick.GatewayID == currentID && pick.TLSPin == cfg.TLS.PinSHA256 {
		return cfg, pick, false, nil
	}
	cfg.GatewayURL = strings.TrimRight(pick.Attach, "/")
	cfg.GatewayID = pick.NodeGatewayID
	cfg.GatewayPublicKeyHex = pick.NodePublicKey
	// ADR-037 P4: a gateway that pins its certificate in the signed advert is trusted by that pin alone (its own
	// private CA is unknown here); one without a pin is checked against the usual roots. The pin of an earlier
	// gateway never carries over (auto mode refuses an operator pin, ParseConfig). SECURITY: CWE-295, CWE-345.
	cfg.TLS.PinSHA256, cfg.TLS.PinOnly = pick.TLSPin, pick.TLSPin != ""
	// ADR-026 phase 6: a gateway behind NAT (attach URL is its relay name) is reached through the node's own reach
	// dialer with the advert's signed relays and rendezvous; any other gateway directly. Never the previous
	// gateway's relays (CWE-441). Relay TLS uses the system roots.
	// Phase 7: the node's own reach.turn (borrow, own TURN) is a node setting, not the previous gateway's, so it stays.
	// SHP-N3: so is reach.require_post_quantum, which counts for a directly reached gateway too.
	turn, requirePQ := cfg.Reach.TURN, cfg.Reach.RequirePostQuantum
	// SECURITY: a gateway from a directory is reached at public addresses only (CWE-918); a LAN gateway's URL is the
	// literal address that answered.
	cfg.Reach = ReachConfig{RequirePostQuantum: requirePQ, publicGateway: !allowPrivate && !pick.lan}
	if isReachHost(cfg.GatewayURL) {
		cfg.Reach = ReachConfig{Relays: append([]string{}, pick.Relays...), Rendezvous: append([]string{}, pick.Rendezvous...),
			STUN: append([]string{}, pick.STUN...), AllowPrivateRelay: allowPrivate, TURN: turn, RequirePostQuantum: requirePQ}
	}
	if !hex64.MatchString(cfg.GatewayPublicKeyHex) || !nodeIDRe.MatchString(cfg.GatewayID) {
		return cfg, DiscoveryEntry{}, false, errors.New("advertised gateway identity is malformed")
	}
	if !allowPrivate {
		if err := validateTLSConfig(cfg.GatewayURL, cfg.TLS); err != nil {
			return cfg, DiscoveryEntry{}, false, errors.New("tls settings do not fit the discovered gateway")
		}
	}
	return cfg, pick, true, nil
}

// PunchOnly reports whether a pick is a gateway behind NAT with no relay (a rendezvous-only advert, 2026-12-07): it
// is reached only by hole punching, with no relay fallback. The native Go node punches itself; the volunteer setup's
// gateway relay sidecar (p2pegress) punches too, but only with STUN servers, so the setup asks for such picks
// explicitly (p2pnode --join-pick-punch).
func PunchOnly(cfg Config, pick DiscoveryEntry) bool {
	return isReachHost(cfg.GatewayURL) && len(pick.Relays) == 0
}

// joinPickURL is the exact shape a printed attach or relay URL must have: https, a host name or address, an optional
// port and path, and none of the characters a shell or a line-based parser treats specially.
var joinPickURL = regexp.MustCompile(`^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?$`)

// JoinPickLines formats the gateway ResolveAuto picked as the key=value lines `p2pnode --join-pick` prints (ADR-037
// P4): attach, gateway_id, public_key, tls_pin ("" without one), relays (comma list, "" without), rendezvous (comma
// list, "" without; 2026-12-07), advert_id and median_ms. cfg is ResolveAuto's result, pick its entry. A
// rendezvous-only pick (PunchOnly) is printed with empty relays; the caller decides whether it may use one.
// Errors when any value is not in its exact format.
// Security: every value is matched against a strict pattern before it is printed, so a hostile advert that slipped a
// line break or shell text into a field cannot inject a line into the volunteer setup's parser (CWE-93, CWE-20).
func JoinPickLines(cfg Config, pick DiscoveryEntry) (string, error) {
	if !joinPickURL.MatchString(cfg.GatewayURL) || !nodeIDRe.MatchString(cfg.GatewayID) || !hex64.MatchString(cfg.GatewayPublicKeyHex) {
		return "", errors.New("picked gateway has a malformed address or identity")
	}
	if pick.TLSPin != "" && !hex64.MatchString(pick.TLSPin) {
		return "", errors.New("picked gateway has a malformed certificate pin")
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(pick.GatewayID) {
		return "", errors.New("picked gateway has a malformed advert id")
	}
	// SECURITY: relays and rendezvous services are re-checked against the exact URL shape before printing (CWE-93).
	urls := func(what string, list []string) (string, error) {
		out := make([]string, 0, len(list))
		for _, r := range list {
			r = strings.TrimRight(r, "/")
			if !joinPickURL.MatchString(r) {
				return "", errors.New("picked gateway has a malformed " + what)
			}
			out = append(out, r)
		}
		return strings.Join(out, ","), nil
	}
	relays, err := urls("relay", pick.Relays)
	if err != nil {
		return "", err
	}
	rendezvous, err := urls("rendezvous service", pick.Rendezvous)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("attach=%s\ngateway_id=%s\npublic_key=%s\ntls_pin=%s\nrelays=%s\nrendezvous=%s\nadvert_id=%s\nmedian_ms=%.0f\n",
		cfg.GatewayURL, cfg.GatewayID, cfg.GatewayPublicKeyHex, pick.TLSPin, relays, rendezvous, pick.GatewayID, pick.MedianMS), nil
}

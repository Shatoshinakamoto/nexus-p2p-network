// provider_capacity.go - A10.2: Cross-repo provider capacity offer, Ed25519-signed advert,
// replay-protected registry, deterministic no-port-forward reachability fallback, and idle-budget
// resource reservations. Mirrors the private master repository, master/registry/src/provider_capacity.ts
// field-for-field ("nexus-provider-capacity/v1").
//
// Security controls (CWE-20, CWE-294, CWE-345, CWE-347, CWE-400, CWE-770, CWE-918; NIST AC-6/SC-5/SC-7):
//   - Strict JSON decode (DisallowUnknownFields), 32 KiB cap, bounded integer ranges, low_priority_background=true.
//   - Public HTTPS/WSS URL validation blocking private/loopback/link-local/metadata hosts, userinfo, query & fragment.
//   - Domain-separated Ed25519 signatures ("NEXUS-PROVIDER-CAPACITY-v1\x00"), expiry window <= 24h, replay nonce map.
//   - Quote-only nexus-credit pricing metadata (zero wallets, seeds, private keys, or transfers).
//   - Resource reservations cannot exceed an active offer's declared idle budgets, belong to the tenant that made them
//     (CWE-639), are bounded before they are added up (CWE-190), limited per tenant, and end by themselves (CWE-772).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	ProviderCapacitySchema    = "nexus-provider-capacity/v1"
	ProviderCreditAsset       = "nexus-credit"
	providerCapacitySigPrefix = "NEXUS-PROVIDER-CAPACITY-v1\x00"

	maxCapacityOfferBytes     = 32 << 10
	maxCapacityProviderIDLen  = 128
	maxCapacityStorageBytes   = int64(1_000_000_000_000_000) // 1 PB
	maxCapacityBandwidthMbps  = 1_000_000
	maxCapacityCPUMillis      = 1_024_000
	maxCapacityGPUCount       = 128
	maxCapacityGPUVRAMBytes   = int64(1_000_000_000_000_000)
	maxCapacityJobs           = 1_024
	maxCapacitySandboxes      = 1_024
	maxCapacityPriceMicro     = int64(1_000_000_000_000)
	maxCapacityQuoteTTLSec    = 86_400
	maxCapacityOfferTTLSec    = 86_400
	maxCapacityClockSkewSec   = 300
	maxCapacityURLsPerKind    = 8
	maxCapacityURLLen         = 512
	maxCapacityRegistryOffers = 10_000
	maxCapacitySeenNonces     = 100_000 // about 10 renewals of every offer within one advert lifetime
	maxCapacityReservations   = 10_000
	maxReservationsPerTenant  = 100
	defaultReservationTTLSec  = 3_600
	maxReservationTTLSec      = 86_400
	capacityOwnerKeepSec      = 30 * 86_400 // a provider_id stays with its key so long after its last offer
	maxCapacityOwners         = 100_000
)

var (
	capacityProviderIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	capacityNonceRe      = regexp.MustCompile(`^[0-9a-f]{32,64}$`)
	capacityResIDRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// ProviderPriceQuote holds quote-only nexus-credit rates; no wallet or settlement data is allowed.
type ProviderPriceQuote struct {
	Asset                 string `json:"asset"`
	ComputeMicroPerMinute int64  `json:"compute_micro_per_minute"`
	StorageMicroPerGiBDay int64  `json:"storage_micro_per_gib_day"`
	EgressMicroPerGiB     int64  `json:"egress_micro_per_gib"`
	QuoteTTLSeconds       int64  `json:"quote_ttl_seconds"`
}

// ProviderReachability advertises public endpoints without requiring inbound port forwarding.
type ProviderReachability struct {
	DirectURLs     []string `json:"direct_urls"`
	RendezvousURLs []string `json:"rendezvous_urls"`
	RelayURLs      []string `json:"relay_urls"`
}

// ProviderCapacityOffer matches the private master repository's nexus-provider-capacity/v1 schema exactly.
type ProviderCapacityOffer struct {
	Schema                string               `json:"schema"`
	ProviderID            string               `json:"provider_id"`
	IssuedAt              int64                `json:"issued_at"`
	ExpiresAt             int64                `json:"expires_at"`
	StorageBytes          int64                `json:"storage_bytes"`
	WorkspaceBytes        int64                `json:"workspace_bytes"`
	CPUMillis             int64                `json:"cpu_millis"`
	GPUCount              int64                `json:"gpu_count"`
	GPUVRAMBytes          int64                `json:"gpu_vram_bytes"`
	NetworkEgressMbps     int64                `json:"network_egress_mbps"`
	MaxConcurrentJobs     int64                `json:"max_concurrent_jobs"`
	MaxSandboxes          int64                `json:"max_sandboxes"`
	LowPriorityBackground bool                 `json:"low_priority_background"`
	Pricing               *ProviderPriceQuote  `json:"pricing,omitempty"`
	Reachability          ProviderReachability `json:"reachability"`
}

// SignedProviderCapacityAdvert binds an offer and replay-protection nonce to an Ed25519 provider key.
type SignedProviderCapacityAdvert struct {
	Offer        ProviderCapacityOffer `json:"offer"`
	NonceHex     string                `json:"nonce_hex"`
	PublicKeyHex string                `json:"public_key_hex"`
	SignatureB64 string                `json:"signature_b64"`
}

// ProviderReachDecision reports the selected path (direct | rendezvous | relay) and endpoint.
type ProviderReachDecision struct {
	Path     string `json:"path"`
	Endpoint string `json:"endpoint"`
}

// ProviderReservationRequest asks to hold capacity from an active provider offer.
type ProviderReservationRequest struct {
	ReservationID  string `json:"reservation_id"`
	ProviderID     string `json:"provider_id"`
	StorageBytes   int64  `json:"storage_bytes"`
	WorkspaceBytes int64  `json:"workspace_bytes"`
	CPUMillis      int64  `json:"cpu_millis"`
	GPUCount       int64  `json:"gpu_count"`
	GPUVRAMBytes   int64  `json:"gpu_vram_bytes"`
	Jobs           int64  `json:"jobs"`
	Sandboxes      int64  `json:"sandboxes"`
	TTLSeconds     int64  `json:"ttl_seconds,omitempty"` // 0: one hour; at most a day
}

// capacityReservation is a request that was granted: whose it is and when it ends.
type capacityReservation struct {
	ProviderReservationRequest
	tenant  string
	expires int64
}

// ParseProviderCapacityOfferJSON strictly decodes and validates raw JSON bytes against nexus-provider-capacity/v1.
func ParseProviderCapacityOfferJSON(raw []byte, now int64) (ProviderCapacityOffer, error) {
	if len(raw) == 0 || len(raw) > maxCapacityOfferBytes {
		return ProviderCapacityOffer{}, errors.New("bad_type: offer JSON size out of bounds")
	}
	var offer ProviderCapacityOffer
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&offer); err != nil {
		return ProviderCapacityOffer{}, fmt.Errorf("unknown_field: %w", err)
	}
	if err := ValidateAndNormalizeProviderCapacityOffer(&offer, now); err != nil {
		return ProviderCapacityOffer{}, err
	}
	return offer, nil
}

// ValidateAndNormalizeProviderCapacityOffer checks bounds, public URLs, clock skew, and pricing metadata.
func ValidateAndNormalizeProviderCapacityOffer(o *ProviderCapacityOffer, now int64) error {
	if o == nil {
		return errors.New("bad_type: nil offer")
	}
	if o.Schema != ProviderCapacitySchema {
		return errors.New("bad_schema: expected nexus-provider-capacity/v1")
	}
	if len(o.ProviderID) == 0 || len(o.ProviderID) > maxCapacityProviderIDLen || !capacityProviderIDRe.MatchString(o.ProviderID) {
		return errors.New("bad_provider_id: invalid provider_id")
	}
	if o.IssuedAt < 0 || o.ExpiresAt <= o.IssuedAt || o.ExpiresAt-o.IssuedAt > maxCapacityOfferTTLSec {
		return errors.New("bad_time: invalid issued_at/expires_at window")
	}
	if now < o.IssuedAt-maxCapacityClockSkewSec || now > o.ExpiresAt {
		return errors.New("bad_time: offer expired or issued too far in the future")
	}
	if o.StorageBytes < 0 || o.StorageBytes > maxCapacityStorageBytes ||
		o.WorkspaceBytes < 0 || o.WorkspaceBytes > o.StorageBytes ||
		o.CPUMillis < 1 || o.CPUMillis > maxCapacityCPUMillis ||
		o.GPUCount < 0 || o.GPUCount > maxCapacityGPUCount ||
		o.GPUVRAMBytes < 0 || o.GPUVRAMBytes > maxCapacityGPUVRAMBytes ||
		o.NetworkEgressMbps < 0 || o.NetworkEgressMbps > maxCapacityBandwidthMbps ||
		o.MaxConcurrentJobs < 1 || o.MaxConcurrentJobs > maxCapacityJobs ||
		o.MaxSandboxes < 0 || o.MaxSandboxes > maxCapacitySandboxes ||
		!o.LowPriorityBackground {
		return errors.New("bad_capacity: capacity out of bounds or low_priority_background is false")
	}
	direct, err := normalizePublicURLList(o.Reachability.DirectURLs, true)
	if err != nil {
		return fmt.Errorf("bad_reachability: direct_urls: %w", err)
	}
	rendezvous, err := normalizePublicURLList(o.Reachability.RendezvousURLs, false)
	if err != nil {
		return fmt.Errorf("bad_reachability: rendezvous_urls: %w", err)
	}
	relay, err := normalizePublicURLList(o.Reachability.RelayURLs, true)
	if err != nil {
		return fmt.Errorf("bad_reachability: relay_urls: %w", err)
	}
	if len(direct) == 0 && len(rendezvous) == 0 && len(relay) == 0 {
		return errors.New("bad_reachability: at least one public direct, rendezvous, or relay URL is required")
	}
	o.Reachability.DirectURLs = direct
	o.Reachability.RendezvousURLs = rendezvous
	o.Reachability.RelayURLs = relay
	if o.Pricing != nil {
		p := o.Pricing
		if p.Asset != ProviderCreditAsset ||
			p.ComputeMicroPerMinute < 0 || p.ComputeMicroPerMinute > maxCapacityPriceMicro ||
			p.StorageMicroPerGiBDay < 0 || p.StorageMicroPerGiBDay > maxCapacityPriceMicro ||
			p.EgressMicroPerGiB < 0 || p.EgressMicroPerGiB > maxCapacityPriceMicro ||
			p.QuoteTTLSeconds < 1 || p.QuoteTTLSeconds > maxCapacityQuoteTTLSec {
			return errors.New("bad_pricing: invalid quote-only nexus-credit pricing")
		}
	}
	return nil
}

func normalizePublicURLList(raw []string, allowWSS bool) ([]string, error) {
	if len(raw) > maxCapacityURLsPerKind {
		return nil, fmt.Errorf("exceeds limit of %d URLs", maxCapacityURLsPerKind)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if !isPublicProviderURL(item, allowWSS) {
			return nil, fmt.Errorf("refused non-public or malformed URL %q", item)
		}
		if _, dup := seen[item]; !dup {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	sort.Strings(out)
	return out, nil
}

func isPublicProviderURL(raw string, allowWSS bool) bool {
	if raw == "" || len(raw) > maxCapacityURLLen {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" && !(allowWSS && u.Scheme == "wss") {
		return false
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") // "localhost." is the same name as "localhost"
	if ip := net.ParseIP(host); ip != nil {
		v4 := ip.To4()
		cgnat := v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 // 100.64.0.0/10, the shared address space of RFC 6598
		return !(cgnat || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast())
	}
	dot := strings.LastIndexByte(host, '.')
	if dot < 1 {
		return false // no name on the internet has no dot; "2130706433" is 127.0.0.1 to many programs
	}
	// SECURITY: a last part that starts with a digit is a short or odd form of an address ("127.1", "0x7f.1"), which
	// net.ParseIP does not read but resolvers do (CWE-918). No top-level domain starts with a digit.
	last := host[dot+1:]
	if last == "" || (last[0] >= '0' && last[0] <= '9') {
		return false
	}
	return !privateNameEndings[last] && !strings.HasSuffix(host, ".home.arpa")
}

// privateNameEndings are last parts of names that only a local network answers (RFC 6761, RFC 6762, RFC 8375 and common
// router and company defaults). SECURITY: such an address in a public list would point its reader at the reader's own
// network (CWE-918).
var privateNameEndings = map[string]bool{"localhost": true, "local": true, "internal": true, "lan": true, "home": true, "corp": true, "intranet": true, "private": true, "localdomain": true}

// ChooseReachabilityPath selects direct -> rendezvous -> relay without requiring inbound port forwarding.
func ChooseReachabilityPath(r ProviderReachability) (ProviderReachDecision, bool) {
	if len(r.DirectURLs) > 0 {
		return ProviderReachDecision{Path: "direct", Endpoint: r.DirectURLs[0]}, true
	}
	if len(r.RendezvousURLs) > 0 {
		return ProviderReachDecision{Path: "rendezvous", Endpoint: r.RendezvousURLs[0]}, true
	}
	if len(r.RelayURLs) > 0 {
		return ProviderReachDecision{Path: "relay", Endpoint: r.RelayURLs[0]}, true
	}
	return ProviderReachDecision{Path: "unavailable"}, false
}

// canonicalCapacityPayload builds the deterministic domain-separated bytes signed by Ed25519.
func canonicalCapacityPayload(o ProviderCapacityOffer, nonceHex string) []byte {
	var b strings.Builder
	b.WriteString(providerCapacitySigPrefix)
	writeField := func(v string) {
		b.WriteString(v)
		b.WriteByte('\n')
	}
	writeField(o.Schema)
	writeField(o.ProviderID)
	writeField(strconv.FormatInt(o.IssuedAt, 10))
	writeField(strconv.FormatInt(o.ExpiresAt, 10))
	writeField(strconv.FormatInt(o.StorageBytes, 10))
	writeField(strconv.FormatInt(o.WorkspaceBytes, 10))
	writeField(strconv.FormatInt(o.CPUMillis, 10))
	writeField(strconv.FormatInt(o.GPUCount, 10))
	writeField(strconv.FormatInt(o.GPUVRAMBytes, 10))
	writeField(strconv.FormatInt(o.NetworkEgressMbps, 10))
	writeField(strconv.FormatInt(o.MaxConcurrentJobs, 10))
	writeField(strconv.FormatInt(o.MaxSandboxes, 10))
	writeField(strconv.FormatBool(o.LowPriorityBackground))
	if o.Pricing != nil {
		writeField("pricing=1")
		writeField(o.Pricing.Asset)
		writeField(strconv.FormatInt(o.Pricing.ComputeMicroPerMinute, 10))
		writeField(strconv.FormatInt(o.Pricing.StorageMicroPerGiBDay, 10))
		writeField(strconv.FormatInt(o.Pricing.EgressMicroPerGiB, 10))
		writeField(strconv.FormatInt(o.Pricing.QuoteTTLSeconds, 10))
	} else {
		writeField("pricing=0")
	}
	writeField("direct=" + strings.Join(o.Reachability.DirectURLs, ","))
	writeField("rendezvous=" + strings.Join(o.Reachability.RendezvousURLs, ","))
	writeField("relay=" + strings.Join(o.Reachability.RelayURLs, ","))
	writeField("nonce=" + strings.ToLower(nonceHex))
	return []byte(b.String())
}

// SignProviderCapacityOffer normalizes, validates, and signs an advert with the provider's Ed25519 key.
func SignProviderCapacityOffer(offer ProviderCapacityOffer, nonceHex string, priv ed25519.PrivateKey, now int64) (SignedProviderCapacityAdvert, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedProviderCapacityAdvert{}, errors.New("invalid Ed25519 private key length")
	}
	nonceHex = strings.ToLower(strings.TrimSpace(nonceHex))
	if !capacityNonceRe.MatchString(nonceHex) {
		return SignedProviderCapacityAdvert{}, errors.New("nonce_hex must be 32-64 lowercase hex chars")
	}
	if err := ValidateAndNormalizeProviderCapacityOffer(&offer, now); err != nil {
		return SignedProviderCapacityAdvert{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, canonicalCapacityPayload(offer, nonceHex))
	return SignedProviderCapacityAdvert{
		Offer:        offer,
		NonceHex:     nonceHex,
		PublicKeyHex: hex.EncodeToString(pub),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifySignedProviderCapacityAdvert verifies offer schema, bounds, URLs, expiry, and Ed25519 signature.
func VerifySignedProviderCapacityAdvert(ad *SignedProviderCapacityAdvert, now int64) error {
	if ad == nil {
		return errors.New("nil advert")
	}
	nonce := strings.ToLower(strings.TrimSpace(ad.NonceHex))
	if !capacityNonceRe.MatchString(nonce) {
		return errors.New("invalid nonce_hex")
	}
	pubBytes, err := hex.DecodeString(strings.TrimSpace(ad.PublicKeyHex))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("invalid public_key_hex")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ad.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature_b64")
	}
	normalized := ad.Offer
	if err := ValidateAndNormalizeProviderCapacityOffer(&normalized, now); err != nil {
		return err
	}
	// Verify against the exact advertised slices after ensuring normalization matches (prevents unsorted malleability).
	if !equalSlices(ad.Offer.Reachability.DirectURLs, normalized.Reachability.DirectURLs) ||
		!equalSlices(ad.Offer.Reachability.RendezvousURLs, normalized.Reachability.RendezvousURLs) ||
		!equalSlices(ad.Offer.Reachability.RelayURLs, normalized.Reachability.RelayURLs) {
		return errors.New("reachability URLs must be deduplicated and sorted before signing")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), canonicalCapacityPayload(normalized, nonce), sig) {
		return errors.New("invalid provider capacity advert signature")
	}
	ad.Offer = normalized
	ad.NonceHex = nonce
	return nil
}

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type providerCapacityUsage struct {
	storageBytes   int64
	workspaceBytes int64
	cpuMillis      int64
	gpuCount       int64
	gpuVRAMBytes   int64
	jobs           int64
	sandboxes      int64
}

// ProviderCapacityRegistry stores verified signed adverts with replay rejection and idle-budget reservations.
type ProviderCapacityRegistry struct {
	mu           sync.Mutex
	adverts      map[string]SignedProviderCapacityAdvert
	seenNonces   map[string]int64               // nonce -> expires_at
	reservations map[string]capacityReservation // tenant + "/" + reservation_id ('/' is not allowed in an id)
	usage        map[string]providerCapacityUsage
	owners       map[string]capacityOwner // provider_id -> whose it is, also for a while after its last offer
}

// capacityOwner is the key that a provider_id belongs to, until a time.
type capacityOwner struct {
	key   string // lower case
	until int64
}

func NewProviderCapacityRegistry() *ProviderCapacityRegistry {
	return &ProviderCapacityRegistry{
		adverts:      make(map[string]SignedProviderCapacityAdvert),
		seenNonces:   make(map[string]int64),
		reservations: make(map[string]capacityReservation),
		usage:        make(map[string]providerCapacityUsage),
		owners:       make(map[string]capacityOwner),
	}
}

func (r *ProviderCapacityRegistry) pruneLocked(now int64) {
	for id, ad := range r.adverts {
		if now > ad.Offer.ExpiresAt {
			delete(r.adverts, id)
		}
	}
	for nonce, exp := range r.seenNonces {
		if now > exp {
			delete(r.seenNonces, nonce)
		}
	}
	// After the offers, because a reservation ends with the offer it was made on.
	for key, res := range r.reservations {
		if _, live := r.adverts[res.ProviderID]; !live || now >= res.expires {
			r.freeLocked(key, res)
		}
	}
}

// SignedBy reports whether publicKeyHex is the key of the provider's current offer.
func (r *ProviderCapacityRegistry) SignedBy(providerID, publicKeyHex string, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	ad, ok := r.adverts[providerID]
	return ok && strings.EqualFold(strings.TrimSpace(ad.PublicKeyHex), strings.TrimSpace(publicKeyHex))
}

// Register verifies and stores a signed advert, refusing replayed nonces. A provider_id belongs to the key that used it first,
// until 30 days after its last offer.
//
// SECURITY: a provider that is off for a day must not lose its name, and its chain of receipts, to another key (CWE-345).
// The table is kept in memory: after a restart of the gateway the first key counts again.
func (r *ProviderCapacityRegistry) Register(ad SignedProviderCapacityAdvert, now int64) error {
	if err := VerifySignedProviderCapacityAdvert(&ad, now); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	nonceKey := ad.Offer.ProviderID + ":" + ad.NonceHex
	if _, seen := r.seenNonces[nonceKey]; seen {
		return errors.New("replayed provider capacity advert nonce")
	}
	key := strings.ToLower(strings.TrimSpace(ad.PublicKeyHex))
	if own, ok := r.owners[ad.Offer.ProviderID]; ok && now <= own.until && own.key != key {
		return errors.New("provider_id is already bound to a different signing key")
	}
	// SECURITY: a nonce is remembered until its advert expires, so one provider that keeps renewing could fill the
	// memory (CWE-770). Refuse new adverts then; forgetting a nonce early would allow a replay (CWE-294).
	if len(r.seenNonces) >= maxCapacitySeenNonces {
		return errors.New("provider capacity registry full")
	}
	if prev, ok := r.adverts[ad.Offer.ProviderID]; ok {
		if ad.Offer.IssuedAt < prev.Offer.IssuedAt {
			return errors.New("stale provider capacity advert")
		}
	} else if len(r.adverts) >= maxCapacityRegistryOffers {
		return errors.New("provider capacity registry full")
	}
	if _, known := r.owners[ad.Offer.ProviderID]; !known && len(r.owners) >= maxCapacityOwners {
		r.forgetOwnerLocked()
	}
	r.owners[ad.Offer.ProviderID] = capacityOwner{key, ad.Offer.ExpiresAt + capacityOwnerKeepSec}
	r.adverts[ad.Offer.ProviderID] = ad
	r.seenNonces[nonceKey] = ad.Offer.ExpiresAt
	return nil
}

// forgetOwnerLocked drops the entry of owners that ends first among those without an offer (CWE-770). There is always one,
// because far fewer offers than owners are kept.
func (r *ProviderCapacityRegistry) forgetOwnerLocked() {
	first, until := "", int64(0)
	for id, own := range r.owners {
		if _, live := r.adverts[id]; !live && (first == "" || own.until < until) {
			first, until = id, own.until
		}
	}
	delete(r.owners, first)
}

// Reserve allocates capacity for tenant against an active offer without exceeding its declared idle budgets. It returns the
// path to the provider and the Unix time at which the reservation ends by itself.
func (r *ProviderCapacityRegistry) Reserve(tenant string, req ProviderReservationRequest, now int64) (ProviderReachDecision, int64, error) {
	if tenant == "" {
		return ProviderReachDecision{}, 0, errors.New("a reservation needs a tenant")
	}
	if !capacityResIDRe.MatchString(req.ReservationID) {
		return ProviderReachDecision{}, 0, errors.New("invalid reservation_id")
	}
	if req.StorageBytes < 0 || req.WorkspaceBytes < 0 || req.WorkspaceBytes > req.StorageBytes ||
		req.CPUMillis < 0 || req.GPUCount < 0 || req.GPUVRAMBytes < 0 || req.Jobs < 0 || req.Sandboxes < 0 ||
		// SECURITY: the same limits as an offer, so the sums below cannot overflow (CWE-190).
		req.StorageBytes > maxCapacityStorageBytes || req.CPUMillis > maxCapacityCPUMillis || req.GPUCount > maxCapacityGPUCount ||
		req.GPUVRAMBytes > maxCapacityGPUVRAMBytes || req.Jobs > maxCapacityJobs || req.Sandboxes > maxCapacitySandboxes {
		return ProviderReachDecision{}, 0, errors.New("invalid reservation resource bounds")
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = defaultReservationTTLSec
	}
	if req.TTLSeconds < 1 || req.TTLSeconds > maxReservationTTLSec {
		return ProviderReachDecision{}, 0, errors.New("ttl_seconds must be 1-86400")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	key := tenant + "/" + req.ReservationID
	if _, exists := r.reservations[key]; exists {
		return ProviderReachDecision{}, 0, errors.New("duplicate reservation_id")
	}
	if len(r.reservations) >= maxCapacityReservations {
		return ProviderReachDecision{}, 0, errors.New("reservation table full")
	}
	held := 0
	for _, res := range r.reservations {
		if res.tenant == tenant {
			held++
		}
	}
	if held >= maxReservationsPerTenant {
		return ProviderReachDecision{}, 0, errors.New("this API key has too many open reservations")
	}
	ad, ok := r.adverts[req.ProviderID]
	if !ok {
		return ProviderReachDecision{}, 0, errors.New("provider offer not found or expired")
	}
	u := r.usage[req.ProviderID]
	next := providerCapacityUsage{
		storageBytes:   u.storageBytes + req.StorageBytes,
		workspaceBytes: u.workspaceBytes + req.WorkspaceBytes,
		cpuMillis:      u.cpuMillis + req.CPUMillis,
		gpuCount:       u.gpuCount + req.GPUCount,
		gpuVRAMBytes:   u.gpuVRAMBytes + req.GPUVRAMBytes,
		jobs:           u.jobs + req.Jobs,
		sandboxes:      u.sandboxes + req.Sandboxes,
	}
	o := ad.Offer
	if next.storageBytes > o.StorageBytes || next.workspaceBytes > o.WorkspaceBytes ||
		next.cpuMillis > o.CPUMillis || next.gpuCount > o.GPUCount || next.gpuVRAMBytes > o.GPUVRAMBytes ||
		next.jobs > o.MaxConcurrentJobs || next.sandboxes > o.MaxSandboxes {
		return ProviderReachDecision{}, 0, errors.New("reservation exceeds provider declared idle budget")
	}
	decision, ok := ChooseReachabilityPath(o.Reachability)
	if !ok {
		return ProviderReachDecision{}, 0, errors.New("provider has no reachable endpoint")
	}
	expires := now + req.TTLSeconds
	r.reservations[key] = capacityReservation{req, tenant, expires}
	r.usage[req.ProviderID] = next
	return decision, expires, nil
}

// Release frees tenant's own reservation. Another tenant's reservation is "not found", like one that never was (CWE-204).
func (r *ProviderCapacityRegistry) Release(tenant, reservationID string, now int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	key := tenant + "/" + reservationID
	res, ok := r.reservations[key]
	if !ok {
		return errors.New("reservation not found")
	}
	r.freeLocked(key, res)
	return nil
}

// freeLocked removes a reservation and gives its capacity back to the provider's budget.
func (r *ProviderCapacityRegistry) freeLocked(key string, req capacityReservation) {
	u := r.usage[req.ProviderID]
	u.storageBytes -= req.StorageBytes
	u.workspaceBytes -= req.WorkspaceBytes
	u.cpuMillis -= req.CPUMillis
	u.gpuCount -= req.GPUCount
	u.gpuVRAMBytes -= req.GPUVRAMBytes
	u.jobs -= req.Jobs
	u.sandboxes -= req.Sandboxes
	if u == (providerCapacityUsage{}) {
		delete(r.usage, req.ProviderID)
	} else {
		r.usage[req.ProviderID] = u
	}
	delete(r.reservations, key)
}

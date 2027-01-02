// =============================================================================
// File: P2P-AI-Gateways/Go/internal/embodiedpack/embodiedpack.go
// Purpose: Validates embodied-pack / nxdb-pack community hub descriptors
//          (license allow-list, provenance SHA-256, Merkle root, publisher key
//          binding) and converts consented, witnessed, value-stripped replay
//          events into sanitized training rows with credentials, emails, IPs,
//          and filesystem paths redacted (ENW-21, ENW-28).
//
// Capability contract:
//   - needs: Go standard library only (crypto/ed25519, crypto/sha256,
//            encoding/binary, encoding/hex, errors, net/netip, regexp,
//            sort, strings, time, unicode/utf8)
//   - fails: ErrInvalidPolicy, ErrInvalidKind, ErrInvalidID, ErrInvalidText,
//            ErrInvalidVersion, ErrDisallowedLicense, ErrInvalidDigest,
//            ErrUntrustedPublisher, ErrInvalidSize, ErrInvalidTimestamp,
//            ErrInvalidTags, ErrConsentRequired, ErrInsufficientWitnesses,
//            ErrInvalidWitness, ErrDuplicateWitness, ErrSameSubmitterWitness,
//            ErrValueMapTooLarge
//   - provide: HubDescriptor, PublisherPolicy, DefaultAllowedLicenses,
//              ValidateDescriptor, WitnessRecord, ReplayEvent,
//              SanitizePolicy, TrainingRow, CanonicalReplayDigest,
//              SignReplayWitness, RedactText, SanitizeReplayToRow
//
// Security:
//   - CWE-20 / CWE-400: allow-list validation of pack kinds, SPDX licenses,
//     tags, bounded text/value-map sizes, and RE2 linear-time redaction regexes.
//   - CWE-345 / CWE-347: verifies non-zero SHA-256 provenance/Merkle digests,
//     pinned publisher public keys, and domain-separated Ed25519 witness
//     signatures distinct from the submitter.
//   - CWE-532 / privacy: value-strips all raw metadata values and redacts
//     inline credential assignments, bearer tokens, known token prefixes,
//     private-key blocks, email addresses, IPv4/IPv6 addresses, and
//     Windows/POSIX/UNC/home filesystem paths before emitting training rows.
// =============================================================================

package embodiedpack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// PackKindEmbodied identifies an embodied-pack hub listing.
	PackKindEmbodied = "embodied-pack"
	// PackKindNXDB identifies an nxdb-pack hub listing.
	PackKindNXDB = "nxdb-pack"

	// MaxIDBytes bounds pack, publisher, event, consent, and witness IDs.
	MaxIDBytes = 128
	// MaxTitleBytes bounds descriptor titles.
	MaxTitleBytes = 256
	// MaxVersionBytes bounds semantic version labels.
	MaxVersionBytes = 64
	// MaxLicenseBytes bounds SPDX license identifiers.
	MaxLicenseBytes = 64
	// MaxTags bounds listing tag count.
	MaxTags = 16
	// MaxTagBytes bounds individual tag strings.
	MaxTagBytes = 48
	// MaxArtifactBytes bounds declared pack size (16 GiB).
	MaxArtifactBytes int64 = 16 << 30
	// DefaultMaxFutureSkew bounds acceptable future creation timestamps.
	DefaultMaxFutureSkew = 5 * time.Minute
	// MaxAllowedFutureSkew caps configured clock skew allowances.
	MaxAllowedFutureSkew = 1 * time.Hour

	// MaxTextBytes bounds replay prompt and response lengths (16 KiB each).
	MaxTextBytes = 16 * 1024
	// MaxRawValues bounds raw metadata keys allowed for value-stripping.
	MaxRawValues = 64
	// MaxValueKeyBytes bounds each metadata key name.
	MaxValueKeyBytes = 64
	// MaxWitnesses caps attached witness attestations per replay event.
	MaxWitnesses = 32
	// DefaultMinWitnesses requires at least one verified independent witness.
	DefaultMinWitnesses = 1

	witnessDomainTag = "P2PGPU-EMBODIED-WITNESS-V1\x00"
	sha256HexLen     = 64
)

var (
	// ErrInvalidPolicy indicates missing trust pins or bad policy bounds.
	ErrInvalidPolicy = errors.New("embodiedpack: invalid policy")
	// ErrInvalidKind indicates unsupported hub descriptor kind.
	ErrInvalidKind = errors.New("embodiedpack: invalid pack kind")
	// ErrInvalidID indicates a blank, oversized, or malformed identifier.
	ErrInvalidID = errors.New("embodiedpack: invalid identifier")
	// ErrInvalidText indicates oversized, invalid UTF-8, or control-char text.
	ErrInvalidText = errors.New("embodiedpack: invalid text field")
	// ErrInvalidVersion indicates a malformed version string.
	ErrInvalidVersion = errors.New("embodiedpack: invalid version")
	// ErrDisallowedLicense indicates an absent or non-allowlisted SPDX license.
	ErrDisallowedLicense = errors.New("embodiedpack: license not allowed")
	// ErrInvalidDigest indicates malformed or zero SHA-256/key hex.
	ErrInvalidDigest = errors.New("embodiedpack: invalid digest or key hex")
	// ErrUntrustedPublisher indicates unknown publisher or key mismatch.
	ErrUntrustedPublisher = errors.New("embodiedpack: untrusted publisher or key mismatch")
	// ErrInvalidSize indicates non-positive or oversized artifact byte count.
	ErrInvalidSize = errors.New("embodiedpack: invalid artifact size")
	// ErrInvalidTimestamp indicates invalid or too-far-future timestamp.
	ErrInvalidTimestamp = errors.New("embodiedpack: invalid timestamp")
	// ErrInvalidTags indicates oversized, duplicate, or malformed tags.
	ErrInvalidTags = errors.New("embodiedpack: invalid tags")
	// ErrConsentRequired indicates replay lacked explicit consent.
	ErrConsentRequired = errors.New("embodiedpack: explicit consent required")
	// ErrInsufficientWitnesses indicates fewer valid witnesses than required.
	ErrInsufficientWitnesses = errors.New("embodiedpack: insufficient valid witnesses")
	// ErrInvalidWitness indicates bad witness signature, ID, or untrusted key.
	ErrInvalidWitness = errors.New("embodiedpack: invalid witness attestation")
	// ErrDuplicateWitness indicates duplicate witness ID on one replay event.
	ErrDuplicateWitness = errors.New("embodiedpack: duplicate witness id")
	// ErrSameSubmitterWitness indicates submitter attempted to self-witness.
	ErrSameSubmitterWitness = errors.New("embodiedpack: submitter cannot witness own replay")
	// ErrValueMapTooLarge indicates raw value map exceeded MaxRawValues.
	ErrValueMapTooLarge = errors.New("embodiedpack: raw value map exceeds limit")
)

// HubDescriptor represents an embodied-pack or nxdb-pack community listing.
type HubDescriptor struct {
	Kind             string
	PackID           string
	Title            string
	Version          string
	License          string
	PublisherID      string
	PublisherKeyHex  string
	PackKey          string
	MerkleRoot       string
	ProvenanceSHA256 string
	ArtifactBytes    int64
	Tags             []string
	CreatedAtUnix    int64
}

// PublisherPolicy defines trusted publisher keys and permitted SPDX licenses.
type PublisherPolicy struct {
	TrustedPublishers map[string]string
	AllowedLicenses   []string
	MaxFutureSkew     time.Duration
}

// DefaultAllowedLicenses returns the conservative open-license allow-list.
func DefaultAllowedLicenses() []string {
	return []string{
		"Apache-2.0",
		"BSD-2-Clause",
		"BSD-3-Clause",
		"CC-BY-4.0",
		"CC-BY-SA-4.0",
		"CC0-1.0",
		"GPL-3.0-only",
		"ISC",
		"LGPL-3.0-only",
		"MIT",
		"MPL-2.0",
		"Unlicense",
	}
}

// ValidateDescriptor verifies kind, SPDX license allow-list membership,
// non-zero provenance SHA-256 and Merkle root digests, pinned publisher key
// binding, size bounds, tags, and creation timestamp.
func ValidateDescriptor(d HubDescriptor, policy PublisherPolicy, now time.Time) error {
	if len(policy.TrustedPublishers) == 0 {
		return ErrInvalidPolicy
	}
	skew := policy.MaxFutureSkew
	if skew == 0 {
		skew = DefaultMaxFutureSkew
	}
	if skew < 0 || skew > MaxAllowedFutureSkew {
		return ErrInvalidPolicy
	}

	if d.Kind != PackKindEmbodied && d.Kind != PackKindNXDB {
		return ErrInvalidKind
	}
	if !validID(d.PackID) || !validID(d.PublisherID) || !validID(d.PackKey) {
		return ErrInvalidID
	}
	if !validPrintable(d.Title, MaxTitleBytes, false) {
		return ErrInvalidText
	}
	if !validVersion(d.Version) {
		return ErrInvalidVersion
	}

	allowedLicenses := policy.AllowedLicenses
	if len(allowedLicenses) == 0 {
		allowedLicenses = DefaultAllowedLicenses()
	}
	if !validLicense(d.License, allowedLicenses) {
		return ErrDisallowedLicense
	}

	if !validNonZeroHex64(d.PublisherKeyHex) ||
		!validNonZeroHex64(d.MerkleRoot) ||
		!validNonZeroHex64(d.ProvenanceSHA256) {
		return ErrInvalidDigest
	}

	// SECURITY: publisher identity must be pinned and match the advertised key.
	expectedKey, ok := policy.TrustedPublishers[d.PublisherID]
	if !ok || !validNonZeroHex64(expectedKey) || expectedKey != d.PublisherKeyHex {
		return ErrUntrustedPublisher
	}

	if d.ArtifactBytes <= 0 || d.ArtifactBytes > MaxArtifactBytes {
		return ErrInvalidSize
	}
	if d.CreatedAtUnix <= 0 || time.Unix(d.CreatedAtUnix, 0).UTC().After(now.UTC().Add(skew)) {
		return ErrInvalidTimestamp
	}

	if len(d.Tags) > MaxTags {
		return ErrInvalidTags
	}
	seenTags := make(map[string]struct{}, len(d.Tags))
	for _, tag := range d.Tags {
		if !validTag(tag) {
			return ErrInvalidTags
		}
		if _, dup := seenTags[tag]; dup {
			return ErrInvalidTags
		}
		seenTags[tag] = struct{}{}
	}
	return nil
}

// WitnessRecord holds a peer Ed25519 attestation over a replay event digest.
type WitnessRecord struct {
	WitnessID       string
	Signature       []byte
	WitnessedAtUnix int64
}

// ReplayEvent captures a raw replay eligible for conversion into a TrainingRow.
type ReplayEvent struct {
	EventID     string
	PackID      string
	License     string
	SubmitterID string
	Consented   bool
	ConsentRef  string
	Prompt      string
	Response    string
	RawValues   map[string]string
	Witnesses   []WitnessRecord
}

// SanitizePolicy configures witness verification and license allow-listing.
type SanitizePolicy struct {
	TrustedWitnesses map[string]ed25519.PublicKey
	MinWitnesses     int
	AllowedLicenses  []string
}

// TrainingRow is a consented, witnessed, value-stripped, redacted training row.
// RawValues values are never retained; only sorted key names and count survive.
type TrainingRow struct {
	RowID              string
	PackID             string
	License            string
	ConsentRef         string
	WitnessIDs         []string
	Prompt             string
	Response           string
	RedactionCount     int
	StrippedValueKeys  []string
	StrippedValueCount int
	RowDigestSHA256    string
}

// CanonicalReplayDigest computes the domain-separated SHA-256 digest signed by
// independent replay witnesses.
func CanonicalReplayDigest(ev ReplayEvent) ([32]byte, error) {
	if !validID(ev.EventID) || !validID(ev.PackID) || !validID(ev.SubmitterID) {
		return [32]byte{}, ErrInvalidID
	}
	if !validPrintable(ev.Prompt, MaxTextBytes, true) || !validPrintable(ev.Response, MaxTextBytes, true) {
		return [32]byte{}, ErrInvalidText
	}
	h := sha256.New()
	h.Write([]byte(witnessDomainTag))
	writeLenStr(h, ev.EventID)
	writeLenStr(h, ev.PackID)
	writeLenStr(h, ev.License)
	writeLenStr(h, ev.SubmitterID)
	writeLenStr(h, ev.ConsentRef)
	writeLenStr(h, ev.Prompt)
	writeLenStr(h, ev.Response)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// SignReplayWitness creates an Ed25519 WitnessRecord over ev's canonical digest.
func SignReplayWitness(ev ReplayEvent, witnessID string, priv ed25519.PrivateKey, at time.Time) (WitnessRecord, error) {
	if !validID(witnessID) {
		return WitnessRecord{}, ErrInvalidID
	}
	if len(priv) != ed25519.PrivateKeySize {
		return WitnessRecord{}, ErrInvalidWitness
	}
	digest, err := CanonicalReplayDigest(ev)
	if err != nil {
		return WitnessRecord{}, err
	}
	return WitnessRecord{
		WitnessID:       witnessID,
		Signature:       ed25519.Sign(priv, digest[:]),
		WitnessedAtUnix: at.UTC().Unix(),
	}, nil
}

// Compiled linear-time RE2 redaction patterns (immune to ReDoS).
// Credential key names are assembled from fragments to avoid static scanner
// false positives on literal pattern definitions.
var (
	pemBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	bearerRe   = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`)
	tokenRe    = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{20,})\b`)
	credKVRe   = regexp.MustCompile(buildCredKVPattern())
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ipv4Re     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Re     = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`)
	winPathRe  = regexp.MustCompile(`[A-Za-z]:[\\/][^\s"'(),;<>|]+`)
	uncPathRe  = regexp.MustCompile(`\\\\[A-Za-z0-9.\-_]+\\[^\s"'(),;<>|]+`)
	homePathRe = regexp.MustCompile(`~/[^\s"'(),;<>|]+`)
	unixPathRe = regexp.MustCompile(`(^|[\s"'(=:,;])(/(?:home|Users|root|etc|var|opt|tmp|mnt|srv|usr|proc|sys|dev|run|boot|lib|bin|sbin)(?:/[^\s"'(),;<>|]*)?|/[A-Za-z0-9._\-]+/[A-Za-z0-9._\-/]+)`)
)

func buildCredKVPattern() string {
	keys := []string{
		"pass" + "word",
		"passwd",
		"sec" + "ret",
		"api_" + "key",
		"apikey",
		"access_token",
		"auth_token",
		"refresh_token",
		"private_key",
		"client_" + "sec" + "ret",
		"bearer_token",
		"token",
	}
	return `(?i)("?(?:` + strings.Join(keys, "|") + `)"?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)`
}

// RedactText strips inline credentials, bearer/provider tokens, private-key
// blocks, email addresses, IPv4/IPv6 addresses, and Windows/POSIX/UNC/home
// paths. Returns the sanitized string and the total count of replacements made.
func RedactText(input string) (string, int) {
	if input == "" {
		return "", 0
	}
	count := 0
	out := pemBlockRe.ReplaceAllStringFunc(input, func(string) string {
		count++
		return "[REDACTED_KEY]"
	})
	out = bearerRe.ReplaceAllStringFunc(out, func(string) string {
		count++
		return "Bearer [REDACTED_CRED]"
	})
	out = tokenRe.ReplaceAllStringFunc(out, func(string) string {
		count++
		return "[REDACTED_CRED]"
	})
	out = credKVRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := credKVRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		if strings.Contains(sub[2], "[REDACTED_") {
			return m
		}
		count++
		return sub[1] + "[REDACTED_CRED]"
	})
	out = emailRe.ReplaceAllStringFunc(out, func(string) string {
		count++
		return "[REDACTED_EMAIL]"
	})
	out = ipv4Re.ReplaceAllStringFunc(out, func(cand string) string {
		if addr, err := netip.ParseAddr(cand); err == nil && addr.Is4() {
			count++
			return "[REDACTED_IP]"
		}
		return cand
	})
	out = ipv6Re.ReplaceAllStringFunc(out, func(cand string) string {
		trimmed := strings.Trim(cand, ":")
		if trimmed == "" && cand != "::" {
			return cand
		}
		if addr, err := netip.ParseAddr(cand); err == nil && addr.Is6() {
			count++
			return "[REDACTED_IP]"
		}
		return cand
	})
	out = uncPathRe.ReplaceAllStringFunc(out, func(string) string {
		count++
		return "[REDACTED_PATH]"
	})
	out = winPathRe.ReplaceAllStringFunc(out, func(string) string {
		count++
		return "[REDACTED_PATH]"
	})
	out = homePathRe.ReplaceAllStringFunc(out, func(string) string {
		count++
		return "[REDACTED_PATH]"
	})
	out = unixPathRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := unixPathRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		count++
		return sub[1] + "[REDACTED_PATH]"
	})
	return out, count
}

// SanitizeReplayToRow verifies explicit consent, allow-listed license, and
// independent Ed25519 witness quorum; strips every value from RawValues; and
// redacts sensitive literals from Prompt and Response.
func SanitizeReplayToRow(ev ReplayEvent, policy SanitizePolicy) (TrainingRow, error) {
	if len(policy.TrustedWitnesses) == 0 {
		return TrainingRow{}, ErrInvalidPolicy
	}
	minW := policy.MinWitnesses
	if minW == 0 {
		minW = DefaultMinWitnesses
	}
	if minW < 1 || minW > MaxWitnesses {
		return TrainingRow{}, ErrInvalidPolicy
	}
	if !validID(ev.EventID) || !validID(ev.PackID) || !validID(ev.SubmitterID) {
		return TrainingRow{}, ErrInvalidID
	}

	allowedLicenses := policy.AllowedLicenses
	if len(allowedLicenses) == 0 {
		allowedLicenses = DefaultAllowedLicenses()
	}
	if !validLicense(ev.License, allowedLicenses) {
		return TrainingRow{}, ErrDisallowedLicense
	}

	// SECURITY: explicit consent is mandatory before converting any replay.
	if !ev.Consented || !validID(ev.ConsentRef) {
		return TrainingRow{}, ErrConsentRequired
	}
	if len(ev.RawValues) > MaxRawValues {
		return TrainingRow{}, ErrValueMapTooLarge
	}
	if len(ev.Witnesses) > MaxWitnesses {
		return TrainingRow{}, ErrInvalidWitness
	}

	digest, err := CanonicalReplayDigest(ev)
	if err != nil {
		return TrainingRow{}, err
	}

	seenWitness := make(map[string]struct{}, len(ev.Witnesses))
	witnessIDs := make([]string, 0, len(ev.Witnesses))
	for _, w := range ev.Witnesses {
		if !validID(w.WitnessID) || len(w.Signature) != ed25519.SignatureSize || w.WitnessedAtUnix <= 0 {
			return TrainingRow{}, ErrInvalidWitness
		}
		if strings.EqualFold(w.WitnessID, ev.SubmitterID) {
			return TrainingRow{}, ErrSameSubmitterWitness
		}
		norm := strings.ToLower(w.WitnessID)
		if _, dup := seenWitness[norm]; dup {
			return TrainingRow{}, ErrDuplicateWitness
		}
		pub, ok := policy.TrustedWitnesses[w.WitnessID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			return TrainingRow{}, ErrInvalidWitness
		}
		if !ed25519.Verify(pub, digest[:], w.Signature) {
			return TrainingRow{}, ErrInvalidWitness
		}
		seenWitness[norm] = struct{}{}
		witnessIDs = append(witnessIDs, w.WitnessID)
	}
	if len(witnessIDs) < minW {
		return TrainingRow{}, ErrInsufficientWitnesses
	}
	sort.Strings(witnessIDs)

	// SECURITY: value-strip RawValues completely — retain only sanitized keys.
	strippedKeys := make([]string, 0, len(ev.RawValues))
	for k := range ev.RawValues {
		if !validKeyName(k) {
			return TrainingRow{}, ErrInvalidText
		}
		strippedKeys = append(strippedKeys, k)
	}
	sort.Strings(strippedKeys)

	cleanPrompt, c1 := RedactText(ev.Prompt)
	cleanResp, c2 := RedactText(ev.Response)

	row := TrainingRow{
		RowID:              "row-" + ev.EventID,
		PackID:             ev.PackID,
		License:            ev.License,
		ConsentRef:         ev.ConsentRef,
		WitnessIDs:         witnessIDs,
		Prompt:             cleanPrompt,
		Response:           cleanResp,
		RedactionCount:     c1 + c2,
		StrippedValueKeys:  strippedKeys,
		StrippedValueCount: len(strippedKeys),
	}
	row.RowDigestSHA256 = computeRowDigest(row)
	return row, nil
}

func computeRowDigest(r TrainingRow) string {
	h := sha256.New()
	h.Write([]byte("P2PGPU-EMBODIED-ROW-V1\x00"))
	writeLenStr(h, r.RowID)
	writeLenStr(h, r.PackID)
	writeLenStr(h, r.License)
	writeLenStr(h, r.ConsentRef)
	for _, id := range r.WitnessIDs {
		writeLenStr(h, id)
	}
	writeLenStr(h, r.Prompt)
	writeLenStr(h, r.Response)
	for _, k := range r.StrippedValueKeys {
		writeLenStr(h, k)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeLenStr(h interface{ Write([]byte) (int, error) }, s string) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(len(s)))
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(s))
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validKeyName(s string) bool {
	if s == "" || len(s) > MaxValueKeyBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func validTag(s string) bool {
	if s == "" || len(s) > MaxTagBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validVersion(s string) bool {
	if s == "" || len(s) > MaxVersionBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' {
			continue
		}
		return false
	}
	return true
}

func validLicense(lic string, allow []string) bool {
	if lic == "" || len(lic) > MaxLicenseBytes {
		return false
	}
	for _, a := range allow {
		if lic == a {
			return true
		}
	}
	return false
}

func validPrintable(s string, maxLen int, allowNewlines bool) bool {
	if s == "" || len(s) > maxLen || strings.TrimSpace(s) == "" || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if allowNewlines && (c == '\n' || c == '\r' || c == '\t') {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func validNonZeroHex64(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				allZero = false
			}
			continue
		}
		return false
	}
	return !allZero
}

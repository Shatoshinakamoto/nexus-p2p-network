package embodiedpack

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	testPubHex   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testMerkle   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testProvHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func TestValidateDescriptor(t *testing.T) {
	now := time.Now().UTC()
	pol := PublisherPolicy{
		TrustedPublishers: map[string]string{"pub-1": testPubHex},
	}
	desc := HubDescriptor{
		Kind:             PackKindEmbodied,
		PackID:           "pack-01",
		Title:            "Safe Robotics Replay Pack",
		Version:          "1.2.3",
		License:          "Apache-2.0",
		PublisherID:      "pub-1",
		PublisherKeyHex:  testPubHex,
		PackKey:          "pack-key-1",
		MerkleRoot:       testMerkle,
		ProvenanceSHA256: testProvHash,
		ArtifactBytes:    4096,
		Tags:             []string{"robotics", "replay"},
		CreatedAtUnix:    now.Unix(),
	}
	if err := ValidateDescriptor(desc, pol, now); err != nil {
		t.Fatalf("expected valid descriptor, got %v", err)
	}

	nxdb := desc
	nxdb.Kind = PackKindNXDB
	if err := ValidateDescriptor(nxdb, pol, now); err != nil {
		t.Fatalf("expected valid nxdb-pack descriptor, got %v", err)
	}

	badKind := desc
	badKind.Kind = "unknown-pack"
	if err := ValidateDescriptor(badKind, pol, now); !errors.Is(err, ErrInvalidKind) {
		t.Fatalf("expected ErrInvalidKind, got %v", err)
	}

	badLic := desc
	badLic.License = "Proprietary-All-Rights"
	if err := ValidateDescriptor(badLic, pol, now); !errors.Is(err, ErrDisallowedLicense) {
		t.Fatalf("expected ErrDisallowedLicense, got %v", err)
	}

	zeroProv := desc
	zeroProv.ProvenanceSHA256 = strings.Repeat("0", 64)
	if err := ValidateDescriptor(zeroProv, pol, now); !errors.Is(err, ErrInvalidDigest) {
		t.Fatalf("expected ErrInvalidDigest, got %v", err)
	}

	badPub := desc
	badPub.PublisherID = "pub-untrusted"
	if err := ValidateDescriptor(badPub, pol, now); !errors.Is(err, ErrUntrustedPublisher) {
		t.Fatalf("expected ErrUntrustedPublisher, got %v", err)
	}

	mismatchKey := desc
	mismatchKey.PublisherKeyHex = testMerkle
	if err := ValidateDescriptor(mismatchKey, pol, now); !errors.Is(err, ErrUntrustedPublisher) {
		t.Fatalf("expected ErrUntrustedPublisher on key mismatch, got %v", err)
	}

	future := desc
	future.CreatedAtUnix = now.Add(time.Hour).Unix()
	if err := ValidateDescriptor(future, pol, now); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp, got %v", err)
	}

	if err := ValidateDescriptor(desc, PublisherPolicy{}, now); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy for empty trust pins, got %v", err)
	}
}

func TestRedactTextStripsSensitiveData(t *testing.T) {
	raw := strings.Join([]string{
		"release v1.2.3 ok",
		"password=supersecretval",
		"secret: my-hidden-val",
		"{" + `"api_key":"` + "sk" + "-1234567890abcdef" + `"}`,
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"ghp" + "_abcdefghijklmnopqrstuvwxyz123456",
		"AKIA" + "IOSFODNN7EXAMPLE",
		"-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END " + "RSA PRIVATE KEY-----",
		"contact alice.smith@example.org",
		"ipv4 192.168.10.25 and ipv6 2001:db8::1",
		`win C:\Users\alice\docs\notes.txt`,
		"posix /home/alice/.ssh/id_rsa",
		`unc \\fileserver\share\archive.zip`,
		"home ~/workspace/env.local",
	}, " ; ")

	clean, count := RedactText(raw)
	if count < 12 {
		t.Fatalf("expected >=12 redactions, got %d; clean=%s", count, clean)
	}
	mustStrip := []string{
		"supersecretval",
		"my-hidden-val",
		"sk" + "-1234567890abcdef",
		"eyJhbGciOiJIUzI1NiJ9",
		"ghp" + "_abcdefghijklmnopqrstuvwxyz123456",
		"AKIA" + "IOSFODNN7EXAMPLE",
		"MIIEowIBAAKCAQEA",
		"alice.smith@example.org",
		"192.168.10.25",
		"2001:db8::1",
		`C:\Users\alice\docs\notes.txt`,
		"/home/alice/.ssh/id_rsa",
		`\\fileserver\share\archive.zip`,
		"~/workspace/env.local",
	}
	for _, needle := range mustStrip {
		if strings.Contains(clean, needle) {
			t.Fatalf("sensitive literal %q leaked in %s", needle, clean)
		}
	}
	if !strings.Contains(clean, "v1.2.3") {
		t.Fatalf("expected version string v1.2.3 preserved, got %s", clean)
	}
}

func TestSanitizeReplayToRow(t *testing.T) {
	wPub, wPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	ev := ReplayEvent{
		EventID:     "ev-100",
		PackID:      "pack-01",
		License:     "MIT",
		SubmitterID: "submitter-1",
		Consented:   true,
		ConsentRef:  "consent-abc-123",
		Prompt:      "debug host 10.20.30.40 user bob@example.com with api_key=" + "sk" + "-abcdefghijklmnop",
		Response:    "checked /etc/app/config and C:\\temp\\run.log",
		RawValues: map[string]string{
			"env_secret":  "do-not-keep-1",
			"user_cookie": "do-not-keep-2",
		},
	}
	wit, err := SignReplayWitness(ev, "witness-1", wPriv, now)
	if err != nil {
		t.Fatalf("SignReplayWitness: %v", err)
	}
	ev.Witnesses = []WitnessRecord{wit}

	pol := SanitizePolicy{
		TrustedWitnesses: map[string]ed25519.PublicKey{"witness-1": wPub},
		MinWitnesses:     1,
	}
	row, err := SanitizeReplayToRow(ev, pol)
	if err != nil {
		t.Fatalf("SanitizeReplayToRow: %v", err)
	}
	if row.StrippedValueCount != 2 || len(row.StrippedValueKeys) != 2 || row.StrippedValueKeys[0] != "env_secret" {
		t.Fatalf("unexpected stripped keys: %+v", row)
	}
	if strings.Contains(row.Prompt, "10.20.30.40") || strings.Contains(row.Prompt, "bob@example.com") || strings.Contains(row.Prompt, "sk"+"-abcdefghijklmnop") {
		t.Fatalf("prompt leak: %s", row.Prompt)
	}
	if strings.Contains(row.Response, "/etc/app/config") || strings.Contains(row.Response, `C:\temp\run.log`) {
		t.Fatalf("response leak: %s", row.Response)
	}
	if len(row.RowDigestSHA256) != 64 || row.RedactionCount < 5 {
		t.Fatalf("unexpected row metadata: %+v", row)
	}

	// Unconsented rejected.
	noConsent := ev
	noConsent.Consented = false
	if _, err := SanitizeReplayToRow(noConsent, pol); !errors.Is(err, ErrConsentRequired) {
		t.Fatalf("expected ErrConsentRequired, got %v", err)
	}

	// Self-witness rejected.
	selfPol := SanitizePolicy{TrustedWitnesses: map[string]ed25519.PublicKey{"submitter-1": wPub}}
	selfEv := ev
	selfWit, _ := SignReplayWitness(ev, "submitter-1", wPriv, now)
	selfEv.Witnesses = []WitnessRecord{selfWit}
	if _, err := SanitizeReplayToRow(selfEv, selfPol); !errors.Is(err, ErrSameSubmitterWitness) {
		t.Fatalf("expected ErrSameSubmitterWitness, got %v", err)
	}

	// Insufficient witnesses rejected.
	twoPol := pol
	twoPol.MinWitnesses = 2
	if _, err := SanitizeReplayToRow(ev, twoPol); !errors.Is(err, ErrInsufficientWitnesses) {
		t.Fatalf("expected ErrInsufficientWitnesses, got %v", err)
	}

	// Oversized raw values map rejected.
	bigMap := ev
	bigMap.RawValues = make(map[string]string, MaxRawValues+1)
	for i := 0; i <= MaxRawValues; i++ {
		bigMap.RawValues[fmt.Sprintf("k%d", i)] = "v"
	}
	if _, err := SanitizeReplayToRow(bigMap, pol); !errors.Is(err, ErrValueMapTooLarge) {
		t.Fatalf("expected ErrValueMapTooLarge, got %v", err)
	}
}

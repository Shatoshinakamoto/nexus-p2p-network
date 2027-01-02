package peerdrift

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	"testing"
	"time"
)

const driftModelDigest = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

func genPeerKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func makeAdvert(now time.Time, endpoints []string) PeerAdvert {
	return PeerAdvert{
		PeerID:          "peer-alpha",
		ProtocolVersion: ProtocolVersion,
		ModelDigest:     driftModelDigest,
		ShardStart:      0,
		ShardEnd:        3,
		Endpoints:       endpoints,
		IssuedAtUnix:    now.Unix(),
		ExpiresAtUnix:   now.Add(10 * time.Minute).Unix(),
	}
}

func TestValidatePeerAdvertOptInAndEndpoints(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pub, priv := genPeerKey(t)

	adv, err := SignPeerAdvert(makeAdvert(now, []string{"quic://198.51.100.10:8443", "https://node.example.org:443"}), priv)
	if err != nil {
		t.Fatalf("SignPeerAdvert: %v", err)
	}

	// Default policy must keep automatic peering disabled.
	def := DefaultPeeringPolicy()
	if def.Enabled {
		t.Fatalf("expected default Enabled=false")
	}
	if err := ValidatePeerAdvert(def, adv, now); !errors.Is(err, ErrAutoPeeringDisabled) {
		t.Fatalf("expected ErrAutoPeeringDisabled, got %v", err)
	}

	pol := PeeringPolicy{
		Enabled:       true,
		MaxTTL:        15 * time.Minute,
		MaxClockSkew:  2 * time.Minute,
		AllowedModels: map[string]struct{}{driftModelDigest: {}},
		TrustedPeers:  map[string]ed25519.PublicKey{"peer-alpha": pub},
	}
	if err := ValidatePeerAdvert(pol, adv, now); err != nil {
		t.Fatalf("expected valid advert, got %v", err)
	}

	// Reject plaintext and private endpoints by default.
	for _, ep := range []string{"http://198.51.100.10:80", "https://127.0.0.1:8443", "tls://10.0.0.5:8443", "https://localhost:443"} {
		bad, _ := SignPeerAdvert(makeAdvert(now, []string{ep}), priv)
		if err := ValidatePeerAdvert(pol, bad, now); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("endpoint %q expected ErrInvalidEndpoint, got %v", ep, err)
		}
	}

	// Explicit private opt-in allows RFC1918 endpoint.
	privPol := pol
	privPol.AllowPrivateEndpoints = true
	lanAdv, _ := SignPeerAdvert(makeAdvert(now, []string{"tls://10.0.0.5:8443"}), priv)
	if err := ValidatePeerAdvert(privPol, lanAdv, now); err != nil {
		t.Fatalf("expected LAN endpoint allowed with AllowPrivateEndpoints=true, got %v", err)
	}

	// Reject expired advert and excessive TTL.
	if err := ValidatePeerAdvert(pol, adv, now.Add(20*time.Minute)); !errors.Is(err, ErrAdvertExpired) {
		t.Fatalf("expected ErrAdvertExpired, got %v", err)
	}
	longAdv := makeAdvert(now, []string{"https://node.example.org:443"})
	longAdv.ExpiresAtUnix = now.Add(30 * time.Minute).Unix()
	longAdv, _ = SignPeerAdvert(longAdv, priv)
	if err := ValidatePeerAdvert(pol, longAdv, now); !errors.Is(err, ErrAdvertExpired) {
		t.Fatalf("expected ErrAdvertExpired for excessive TTL, got %v", err)
	}

	// Reject unpinned peer key.
	_, otherPriv := genPeerKey(t)
	otherAdv, _ := SignPeerAdvert(makeAdvert(now, []string{"https://node.example.org:443"}), otherPriv)
	if err := ValidatePeerAdvert(pol, otherAdv, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for unpinned key, got %v", err)
	}

	// Reject tampered signature.
	tampered := adv
	tampered.Signature = append([]byte(nil), adv.Signature...)
	tampered.Signature[0] ^= 0x01
	if err := ValidatePeerAdvert(pol, tampered, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for bad sig, got %v", err)
	}
}

func TestScoreDriftAndQuorumQuarantine(t *testing.T) {
	pol := DefaultDriftPolicy()

	healthy, err := ScoreDrift(pol, ShardSample{
		StageID:       "stage-0",
		TargetPeerID:  "target-1",
		SamplerPeerID: "sampler-1",
		ModelDigest:   driftModelDigest,
		Reference:     []float64{1.0, 2.0, 3.0, 4.0},
		Observed:      []float64{1.0001, 2.0002, 2.9999, 4.0001},
	})
	if err != nil || healthy.Drifted {
		t.Fatalf("expected healthy sample, got %+v err=%v", healthy, err)
	}

	linfSpike, err := ScoreDrift(pol, ShardSample{
		StageID:       "stage-0",
		TargetPeerID:  "target-1",
		SamplerPeerID: "sampler-2",
		ModelDigest:   driftModelDigest,
		Reference:     []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Observed:      []float64{0.015, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	})
	if err != nil || !linfSpike.Drifted || linfSpike.Reason != "linf_exceeded" {
		t.Fatalf("expected linf_exceeded, got %+v err=%v", linfSpike, err)
	}

	l1Breach, err := ScoreDrift(pol, ShardSample{
		StageID:       "stage-0",
		TargetPeerID:  "target-1",
		SamplerPeerID: "sampler-3",
		ModelDigest:   driftModelDigest,
		Reference:     []float64{1, 1, 1, 1},
		Observed:      []float64{1.005, 1.005, 1.005, 1.005},
	})
	if err != nil || !l1Breach.Drifted || l1Breach.Reason != "l1_mean_exceeded" {
		t.Fatalf("expected l1_mean_exceeded, got %+v err=%v", l1Breach, err)
	}

	// Single drifted sampler stays below quorum=2.
	noQ, err := AssessQuorumQuarantine(pol, []DriftReport{healthy, linfSpike})
	if err != nil || noQ.Quarantine || noQ.DriftedCount != 1 {
		t.Fatalf("expected no quarantine at 1/2, got %+v err=%v", noQ, err)
	}

	// Spoofed Drifted=false must still be caught by policy re-evaluation.
	spoofed := l1Breach
	spoofed.Drifted = false
	yesQ, err := AssessQuorumQuarantine(pol, []DriftReport{healthy, linfSpike, spoofed})
	if err != nil || !yesQ.Quarantine || yesQ.DriftedCount != 2 {
		t.Fatalf("expected quarantine at 2/3, got %+v err=%v", yesQ, err)
	}

	// Duplicate sampler rejected.
	dup := linfSpike
	dup.SamplerPeerID = "SAMPLER-2"
	if _, err := AssessQuorumQuarantine(pol, []DriftReport{linfSpike, dup}); !errors.Is(err, ErrDuplicateSampler) {
		t.Fatalf("expected ErrDuplicateSampler, got %v", err)
	}

	// NaN, Inf, extreme overflow diff, mismatch, and self-sample rejected.
	if _, err := ScoreDrift(pol, ShardSample{
		StageID: "stage-0", TargetPeerID: "t", SamplerPeerID: "s", ModelDigest: driftModelDigest,
		Reference: []float64{math.NaN()}, Observed: []float64{1.0},
	}); !errors.Is(err, ErrNonFiniteValue) {
		t.Fatalf("expected ErrNonFiniteValue for NaN, got %v", err)
	}
	if _, err := ScoreDrift(pol, ShardSample{
		StageID: "stage-0", TargetPeerID: "t", SamplerPeerID: "s", ModelDigest: driftModelDigest,
		Reference: []float64{math.MaxFloat64}, Observed: []float64{-math.MaxFloat64},
	}); !errors.Is(err, ErrNonFiniteValue) {
		t.Fatalf("expected ErrNonFiniteValue for overflow diff, got %v", err)
	}
	if _, err := ScoreDrift(pol, ShardSample{
		StageID: "stage-0", TargetPeerID: "t", SamplerPeerID: "s", ModelDigest: driftModelDigest,
		Reference: []float64{1, 2}, Observed: []float64{1},
	}); !errors.Is(err, ErrVectorLengthMismatch) {
		t.Fatalf("expected ErrVectorLengthMismatch, got %v", err)
	}
	if _, err := ScoreDrift(pol, ShardSample{
		StageID: "stage-0", TargetPeerID: "same", SamplerPeerID: "SAME", ModelDigest: driftModelDigest,
		Reference: []float64{1}, Observed: []float64{1},
	}); !errors.Is(err, ErrInvalidSample) {
		t.Fatalf("expected ErrInvalidSample for self-sample, got %v", err)
	}
}

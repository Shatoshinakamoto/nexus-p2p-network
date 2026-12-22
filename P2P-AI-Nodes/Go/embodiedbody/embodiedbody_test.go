// Tests for embodiedbody: certs and signals round-trip; tampering, outsiders, stale times, non-canonical text and
// wrong pull keys are refused (CWE-347, CWE-294, NIST AC-3).
package embodiedbody

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func key() (string, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return hex.EncodeToString(pub), priv
}

func TestCertAndSignal(t *testing.T) {
	now := time.Now()
	_, owner := key()
	pcHex, pc := key()
	phoneHex, _ := key()
	outHex, out := key()
	sc, err := SignCert([]string{phoneHex, pcHex}, now, now.Add(24*time.Hour), owner)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCert(sc, now)
	if err != nil || !c.Has(pcHex) || c.Has(outHex) {
		t.Fatalf("cert: %v", err)
	}
	if _, err := ParseCert(Signed{Text: strings.Replace(sc.Text, `"v":1`, `"v":1 `, 1), Sig: sc.Sig}, now); err == nil {
		t.Fatal("non-canonical cert accepted")
	}
	if _, err := ParseCert(sc, now.Add(25*time.Hour)); err != ErrStale {
		t.Fatalf("expired cert: %v", err)
	}
	_, other := key()
	forged := Signed{Text: sc.Text, Sig: hex.EncodeToString(ed25519.Sign(other, []byte(CertPrefix+sc.Text)))}
	if _, err := ParseCert(forged, now); err != ErrSignature {
		t.Fatalf("forged cert: %v", err)
	}
	if _, err := SignCert([]string{pcHex}, now, now.Add(500*24*time.Hour), owner); err == nil {
		t.Fatal("over-long cert accepted")
	}
	nonce := strings.Repeat("ab", 16)
	ss, err := SignSignal(c.Owner, "build.finished", strings.Repeat("c", 64), nonce, now, pc)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := VerifySignal(c, ss, now)
	if err != nil || sg.Event != "build.finished" || sg.From != pcHex {
		t.Fatalf("signal: %v", err)
	}
	if _, err := VerifySignal(c, ss, now.Add(2*time.Minute)); err != ErrStale {
		t.Fatalf("stale signal: %v", err)
	}
	so, _ := SignSignal(c.Owner, "build.finished", "", nonce, now, out)
	if _, err := VerifySignal(c, so, now); err != ErrNotMember {
		t.Fatalf("outsider signal: %v", err)
	}
	tampered := Signed{Text: strings.Replace(ss.Text, "build.finished", "door.unlock", 1), Sig: ss.Sig}
	if _, err := VerifySignal(c, tampered, now); err != ErrSignature {
		t.Fatalf("tampered signal: %v", err)
	}
	if _, err := SignSignal(c.Owner, "Build finished at 5pm!", "", nonce, now, pc); err == nil {
		t.Fatal("free-text event accepted")
	}
	ts, sig := PullProof("hp_0123456789abcdef", now, pc)
	if VerifyPull(pcHex, "hp_0123456789abcdef", ts, sig, now) != nil {
		t.Fatal("pull proof")
	}
	if VerifyPull(phoneHex, "hp_0123456789abcdef", ts, sig, now) == nil || VerifyPull(pcHex, "hp_fedcba9876543210", ts, sig, now) == nil {
		t.Fatal("pull proof for another node or provider accepted")
	}
}

// A machine's own certs (ENW-26): this machine is the owner, every other machine is named exactly once, at most
// MaxNodes to a cert, and a list that is not a list of different keys gives nothing at all.
func TestMemberCerts(t *testing.T) {
	now := time.Now()
	self, node := key()
	for _, others := range []int{0, 1, 15, 16, 255} {
		members := []string{self}
		for range others {
			k, _ := key()
			members = append(members, k)
		}
		certs, err := MemberCerts(members, now, node)
		if err != nil || len(certs) != (others+MaxNodes-2)/(MaxNodes-1) {
			t.Fatalf("%d others: %d certs, %v", others, len(certs), err)
		}
		named := map[string]int{}
		for _, s := range certs {
			// The receiver's clock may be two minutes behind the sender's, and it may fetch at the last moment.
			for _, at := range []time.Time{now.Add(-relaySkew), now.Add(QueueLife + relaySkew)} {
				c, err := ParseCert(s, at)
				if err != nil || c.Owner != self || !c.Has(self) {
					t.Fatalf("%d others, at %v: %v", others, at.Sub(now), err)
				}
			}
			c, _ := ParseCert(s, now)
			for _, n := range c.Nodes {
				named[n]++
			}
		}
		for _, m := range members[1:] {
			if named[m] != 1 {
				t.Fatalf("%d others: a machine is named %d times", others, named[m])
			}
		}
	}
	a, _ := key()
	for name, bad := range map[string][]string{"repeated": {self, a, a}, "not a key": {self, "x"}, "upper case": {self, strings.ToUpper(a)}} {
		if c, err := MemberCerts(bad, now, node); err == nil || c != nil {
			t.Fatalf("%s: %v %v", name, c, err)
		}
	}
}

// The gateway takes a signal for a minute, a receiver for as long as the relay may have kept it (ENW-26).
func TestSignalAges(t *testing.T) {
	now := time.Now()
	self, node := key()
	other, _ := key()
	long, _ := SignCert([]string{self, other}, now.Add(-time.Hour), now.Add(time.Hour), node)
	c, err := ParseCert(long, now)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := SignSignal(self, "build.finished", "", strings.Repeat("ab", 16), now, node)
	for _, x := range []struct {
		after             time.Duration
		gateway, receiver bool
	}{
		{-relaySkew - time.Second, false, false}, {-relaySkew + time.Second, false, true},
		{-Fresh - time.Second, false, true}, {-Fresh + time.Second, true, true}, {0, true, true},
		{Fresh - time.Second, true, true}, {Fresh + time.Second, false, true},
		{QueueLife + relaySkew - time.Second, false, true}, {QueueLife + relaySkew + time.Second, false, false},
	} {
		_, g := VerifySignal(c, s, now.Add(x.after))
		_, r := VerifyRelayed(c, s, now.Add(x.after))
		if (g == nil) != x.gateway || (r == nil) != x.receiver {
			t.Errorf("%v after: gateway %v, receiver %v", x.after, g, r)
		}
	}
	// Whatever a receiver can still take after it took it once, it still remembers.
	if first, last := -relaySkew, QueueLife+relaySkew; last-first > RelayMemory {
		t.Fatalf("a signal can come twice: taken %v to %v, remembered %v", first, last, RelayMemory)
	}
}

// A node's own pull proof covers the node, the API key, the bodies and the time, and is not a provider's proof.
func TestNodePullProof(t *testing.T) {
	now := time.Now()
	self, node := key()
	other, _ := key()
	a, _ := key()
	b, _ := key()
	aud := KeyAudience("sk-one")
	ts, sig, err := NodePullProof(aud, []string{a, b}, now, node)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNodePull(self, aud, []string{b, a}, ts, sig, now); err != nil {
		t.Fatalf("the order of the bodies must not matter: %v", err)
	}
	many := make([]string, MaxPullOwners+1)
	for i := range many {
		many[i], _ = key()
	}
	if ts, sig, err := NodePullProof(aud, many[1:], now, node); err != nil || VerifyNodePull(self, aud, many[1:], ts, sig, now) != nil {
		t.Fatalf("a full list: %v", err)
	}
	for name, err := range map[string]error{
		"another node":     VerifyNodePull(other, aud, []string{a, b}, ts, sig, now),
		"another API key":  VerifyNodePull(self, KeyAudience("sk-two"), []string{a, b}, ts, sig, now),
		"fewer bodies":     VerifyNodePull(self, aud, []string{a}, ts, sig, now),
		"other bodies":     VerifyNodePull(self, aud, []string{a, other}, ts, sig, now),
		"no bodies":        VerifyNodePull(self, aud, nil, ts, sig, now),
		"a body twice":     VerifyNodePull(self, aud, []string{a, a}, ts, sig, now),
		"too many bodies":  VerifyNodePull(self, aud, many, ts, sig, now),
		"a word as a body": VerifyNodePull(self, aud, []string{a, "x"}, ts, sig, now),
		"another time":     VerifyNodePull(self, aud, []string{a, b}, ts+1, sig, now),
		"after a minute":   VerifyNodePull(self, aud, []string{a, b}, ts, sig, now.Add(Fresh+time.Second)),
		"from the future":  VerifyNodePull(self, aud, []string{a, b}, ts, sig, now.Add(-Fresh-time.Second)),
		"a provider's proof": func() error {
			ts, sig := PullProof("hp_0123456789abcdef", now, node)
			return VerifyNodePull(self, aud, []string{a, b}, ts, sig, now)
		}(),
		"as a provider proof": VerifyPull(self, "hp_0123456789abcdef", ts, sig, now),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, owners := range map[string][]string{"none": nil, "twice": {a, a}, "a word": {"x"}, "too many": many} {
		if _, _, err := NodePullProof(aud, owners, now, node); err == nil {
			t.Errorf("signed %s", name)
		}
	}
}

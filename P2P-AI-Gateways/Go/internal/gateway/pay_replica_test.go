package gateway

// pay_replica_test.go -- node co-signed paid jobs across gateway replicas (NSR-33e): a paid job that lands on
// replica B and runs on a node attached to replica A is co-signed by the node and recorded on B, both through the
// replica relay (A runs the job) and with failover node sessions (B signs the command itself, using the co-signing
// key from A's MAC-checked advert). Also: adverts carry the key only for job_attest_v1 nodes, a key that does not
// hash to the peer id is refused, and the payer-side check refuses an attestation signed by another node.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

// payConfig returns a Config change that turns paid jobs on (fake facilitator) and the ledger path.
func payConfig(t *testing.T) (func(*Config), string) {
	t.Helper()
	fac := newFakeFacilitator(t)
	dir := t.TempDir()
	prices := filepath.Join(dir, "prices.json")
	writeJSONFile(t, prices, testPriceList())
	tok := filepath.Join(dir, "fac.token")
	if err := os.WriteFile(tok, []byte("test-facilitator-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(dir, "pay-ledger.jsonl")
	return func(c *Config) {
		c.PayQuotes, c.PayQuotesFile, c.PayQuoteKeyFile = true, prices, filepath.Join(dir, "quote.key")
		c.PayFacilitatorURL, c.PayFacilitatorTokenFile, c.PayLedgerFile = fac.srv.URL, tok, ledger
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	}, ledger
}

// signingNode makes f a job_attest_v1 node that answers "hello" and co-signs paid jobs with key (its own by
// default; another key to test a wrong signer).
func signingNode(f *fakeNode, key ed25519.PrivateKey) {
	f.extraCaps = Map{"features": []any{jobAttestFeature}}
	f.onRun = func(b Map) []Map {
		s := sha256.Sum256([]byte("hello"))
		sum := hex.EncodeToString(s[:])
		done := Map{"type": "completed", "tokens": 1, "result_sha256": sum}
		if nonce, _ := b["attest_nonce"].(string); nonce != "" {
			jobID, _ := b["job_id"].(string)
			digest, _ := b["model_digest"].(string)
			k := key
			if k == nil {
				k = f.priv
			}
			done[nodeAttestField] = hex.EncodeToString(ed25519.Sign(k, jobAttestCanonical(jobID, nonce, digest, 1, sum)))
		}
		return []Map{{"type": "token", "token": "hello"}, done}
	}
}

// newPaidReplicas starts replica A (node listener, f attached) and paid replica B on one Redis; failover picks
// failover node sessions (B sends the command itself) instead of the plain relay (A runs it).
func newPaidReplicas(t *testing.T, failover bool, wrongKey ed25519.PrivateKey) (a, b *attachEnv, f *fakeNode, ledger string) {
	t.Helper()
	mr := miniredis.RunT(t)
	key := filepath.Join(t.TempDir(), "node.key")
	payMod, ledger := payConfig(t)
	start := func(mods ...func(*Config)) *attachEnv {
		e := setupAttach(t, func(c *Config) {
			c.NodeKeyFile = key
			for _, m := range mods {
				m(c)
			}
		})
		e.gw.Cfg.ReplicaRelay = true
		if failover {
			e.gw.Cfg.NodeSessions = "failover"
		}
		if err := e.gw.UseSharedState(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		e.gw.relay.start()
		return e
	}
	a, b = start(), start(payMod)
	f = newFakeNode(t, a)
	signingNode(f, wrongKey)
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	waitFor(t, func() bool { return len(attachedNodes(a.gw)) == 1 }, "node routed on A")
	a.gw.relay.syncOnce()
	b.gw.relay.syncOnce()
	if len(relayed(b.gw)) != 1 {
		t.Fatal("B does not route A's node")
	}
	return a, b, f, ledger
}

func TestPaidJobCoSignedAcrossReplicas(t *testing.T) {
	for _, failover := range []bool{false, true} {
		a, b, f, ledger := newPaidReplicas(t, failover, nil)
		// A's advert carries the node's co-signing key, bound to its peer id.
		if k := b.gw.relay.remoteAttestKey(f.peer); hex.EncodeToString(k) != hex.EncodeToString(f.pub) {
			t.Fatalf("failover=%v: B has no co-signing key for the node", failover)
		}
		payOnce(t, b, b.userKey(-1))
		sv := servedLines(t, ledger)
		if len(sv) != 1 || !sv[0].CoSigned || sv[0].PeerID != f.peer || sv[0].NodePublicKey != hex.EncodeToString(f.pub) ||
			!verifyPayServed(sv[0], b.gw.payQuotes.pub) {
			t.Fatalf("failover=%v: served record on B: %+v", failover, sv)
		}
		f.mu.Lock()
		last := f.runs[len(f.runs)-1]
		f.mu.Unlock()
		if n, _ := last["attest_nonce"].(string); n != sv[0].Nonce {
			t.Fatalf("failover=%v: the node got nonce %q, record has %q", failover, n, sv[0].Nonce)
		}
		_ = a
	}
}

func TestPaidJobAcrossReplicasWrongSignerNotCoSigned(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(nil)
	_, b, _, ledger := newPaidReplicas(t, true, other)
	payOnce(t, b, b.userKey(-1))
	sv := servedLines(t, ledger)
	if len(sv) != 1 || sv[0].CoSigned || sv[0].PayoutKey != payPayoutOperator {
		t.Fatalf("a signature by another key was credited: %+v", sv)
	}
}

func TestRelayAdvertAttestKeyBinding(t *testing.T) {
	p := newRelayPair(t) // plain node: no job_attest_v1
	if k := p.b.gw.relay.remoteAttestKey(p.f.peer); k != nil {
		t.Fatal("a node without job_attest_v1 advertised a co-signing key")
	}
	ads := p.a.gw.relay.localAdverts()
	ad := ads[p.f.peer]
	if ad == nil || ad.AttestKey != "" {
		t.Fatalf("advert: %+v", ad)
	}
	// SECURITY: a key that does not hash to the peer id is refused, even with a valid MAC (CWE-345).
	pub, _, _ := ed25519.GenerateKey(nil)
	bad := *ad
	bad.AttestKey = hex.EncodeToString(pub)
	raw := mustJSON(bad)
	v := p.a.gw.relay.id + "." + p.a.gw.relay.mac([]byte("node"), []byte(p.f.peer), []byte(p.a.gw.relay.id), raw) + "." + string(raw)
	if _, err := p.b.gw.relay.validAdvert(p.f.peer, v); err == nil {
		t.Fatal("advert with a foreign co-signing key accepted")
	}
	good := *ad
	good.AttestKey = hex.EncodeToString(p.f.pub)
	raw = mustJSON(good)
	v = p.a.gw.relay.id + "." + p.a.gw.relay.mac([]byte("node"), []byte(p.f.peer), []byte(p.a.gw.relay.id), raw) + "." + string(raw)
	if _, err := p.b.gw.relay.validAdvert(p.f.peer, v); err != nil {
		t.Fatalf("advert with the node's own key refused: %v", err)
	}
	if strings.Contains(string(raw), "\n") {
		t.Fatal("advert JSON has a newline")
	}
}

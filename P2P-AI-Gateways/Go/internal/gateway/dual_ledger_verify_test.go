package gateway

// Tests for the 2026-12-19 dual-receipt hardening (dual_ledger.go verifyDualReceipt): both
// Ed25519 signatures must verify over receiptCanonical, replays are refused, and only admin
// keys can list receipts. Before the fix, any key could store a receipt with fake signatures.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func signedTestReceipt(t *testing.T, id string) DualLedgerReceipt {
	t.Helper()
	ppub, ppriv, _ := ed25519.GenerateKey(rand.Reader)
	cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
	r := DualLedgerReceipt{
		ReceiptID: id, Mode: DualLedgerHybrid,
		ProviderPubkeyHex: hex.EncodeToString(ppub), ConsumerPubkeyHex: hex.EncodeToString(cpub),
		PromptTokens: 120, CompletionTokens: 40, CreditsDelta: 160, CryptoMicroUSD: 25,
		Chain: "base", TxHash: "0xabcdef0123456789abcdef",
	}
	msg := receiptCanonical(r)
	r.ProviderSigHex = hex.EncodeToString(ed25519.Sign(ppriv, msg))
	r.ConsumerSigHex = hex.EncodeToString(ed25519.Sign(cpriv, msg))
	return r
}

// resetDualLedger empties the process-wide ledger so a test counts only its own receipts.
func resetDualLedger() {
	globalDualLedger.mu.Lock()
	defer globalDualLedger.mu.Unlock()
	globalDualLedger.receipts = nil
	globalDualLedger.byID = make(map[string]DualLedgerReceipt)
	globalDualLedger.byChain = make(map[string][]string)
}

func TestVerifyDualReceipt(t *testing.T) {
	good := signedTestReceipt(t, "r-1")
	if msg := verifyDualReceipt(good); msg != "" {
		t.Fatalf("valid receipt refused: %s", msg)
	}
	tampered := good
	tampered.CryptoMicroUSD = 999999
	if verifyDualReceipt(tampered) == "" {
		t.Fatal("receipt with changed amount accepted")
	}
	fake := good
	fake.ProviderSigHex = "aa"
	if verifyDualReceipt(fake) == "" {
		t.Fatal("non-signature accepted")
	}
	swapped := good
	swapped.ConsumerSigHex = good.ProviderSigHex
	if verifyDualReceipt(swapped) == "" {
		t.Fatal("provider signature accepted as consumer signature")
	}
	same := good
	same.ConsumerPubkeyHex = good.ProviderPubkeyHex
	if verifyDualReceipt(same) == "" {
		t.Fatal("self-signed receipt (same key both sides) accepted")
	}
	for _, bad := range []func(*DualLedgerReceipt){
		func(r *DualLedgerReceipt) { r.ReceiptID = "x\ny" },
		func(r *DualLedgerReceipt) { r.Mode = "money" },
		func(r *DualLedgerReceipt) { r.Chain = "dogecoin" },
		func(r *DualLedgerReceipt) { r.TxHash = "not a hash!" },
	} {
		r := good
		bad(&r)
		if verifyDualReceipt(r) == "" {
			t.Fatalf("bad receipt accepted: %+v", r)
		}
	}
}

func TestDualReceiptRouteVerifiesAndHidesList(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-dual-ledger-test-0123456789"
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")
	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	_, user, err := gw.Keys.Create("u", "user", nil, nil)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	resetDualLedger()

	post := func(key string, rec DualLedgerReceipt) int {
		b, _ := json.Marshal(rec)
		req, _ := http.NewRequest("POST", srv.URL+"/v1/p2p/receipts", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	rec := signedTestReceipt(t, "route-1")
	if c := post(user, rec); c != 200 {
		t.Fatalf("valid receipt: status %d", c)
	}
	if c := post(user, rec); c != 409 {
		t.Fatalf("replayed receipt: want 409, got %d", c)
	}
	forged := signedTestReceipt(t, "route-2")
	forged.ConsumerSigHex = forged.ProviderSigHex
	if c := post(user, forged); c != 400 {
		t.Fatalf("forged receipt: want 400, got %d", c)
	}

	list := func(key string) map[string]any {
		req, _ := http.NewRequest("GET", srv.URL+"/v1/p2p/ledger/dual", nil)
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return m
	}
	if _, leaked := list(user)["receipts"]; leaked {
		t.Fatal("non-admin key can read every receipt")
	}
	m := list(cfg.AdminKey)
	if rs, _ := m["receipts"].([]any); len(rs) != 1 {
		t.Fatalf("admin list: want 1 receipt, got %v", m["receipt_count"])
	}
}

// dualReceiptVectorPath is a fixed, signed receipt shared with P2P-AI-Desktop/core
// (crypto_ledger.rs test reads the same file), so both languages build the same canonical
// bytes. UPDATE_VECTOR=1 rewrites it; keys come from fixed test-only seeds.
const dualReceiptVectorPath = "testdata/dual-receipt-vector.json"

func TestDualReceiptSharedVector(t *testing.T) {
	pseed, cseed := make([]byte, 32), make([]byte, 32)
	for i := range pseed {
		pseed[i], cseed[i] = byte(i+1), byte(100+i)
	}
	ppriv, cpriv := ed25519.NewKeyFromSeed(pseed), ed25519.NewKeyFromSeed(cseed)
	r := DualLedgerReceipt{
		ReceiptID: "vec-1", Mode: DualLedgerCrypto,
		ProviderPubkeyHex: hex.EncodeToString(ppriv.Public().(ed25519.PublicKey)),
		ConsumerPubkeyHex: hex.EncodeToString(cpriv.Public().(ed25519.PublicKey)),
		PromptTokens:      1000, CompletionTokens: 250, CreditsDelta: -1250, CryptoMicroUSD: 42,
		Chain: "zksync_era", Exchange: "kucoin", TxHash: "0x00112233445566778899aabbccddeeff",
	}
	msg := receiptCanonical(r)
	r.ProviderSigHex = hex.EncodeToString(ed25519.Sign(ppriv, msg))
	r.ConsumerSigHex = hex.EncodeToString(ed25519.Sign(cpriv, msg))
	want, _ := json.MarshalIndent(r, "", "  ")
	want = append(want, '\n')
	if os.Getenv("UPDATE_VECTOR") == "1" {
		if err := os.WriteFile(dualReceiptVectorPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(dualReceiptVectorPath)
	if err != nil {
		t.Fatalf("read vector (run with UPDATE_VECTOR=1 to create): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("dual receipt vector changed; rerun with UPDATE_VECTOR=1 and update the Desktop core test too")
	}
	var back DualLedgerReceipt
	if err := json.Unmarshal(got, &back); err != nil || verifyDualReceipt(back) != "" {
		t.Fatalf("vector does not verify: %v %q", err, verifyDualReceipt(back))
	}
}

package stagelease

import (
	"errors"
	"testing"
	"time"
)

func TestLeaseExpiryFailoverAndNoStaleExecution(t *testing.T) {
	mgr := New(2)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	l1, err := mgr.Grant("t1", "stage-0", "peer-head", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Verify("t1", "stage-0", "peer-head", l1.Epoch, l1.Nonce, now.Add(10*time.Second)); err != nil {
		t.Fatalf("expected active fence valid, got %v", err)
	}
	if err := mgr.Verify("t2", "stage-0", "peer-head", l1.Epoch, l1.Nonce, now.Add(10*time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant verify must return ErrNotFound, got %v", err)
	}

	// Simulate peer-head crash: lease expires, peer-backup takes over at epoch 2.
	affected := mgr.FailPeer("peer-head")
	if len(affected) != 1 || affected[0].StageID != "stage-0" {
		t.Fatalf("unexpected affected leases: %+v", affected)
	}
	if err := mgr.Verify("t1", "stage-0", "peer-head", l1.Epoch, l1.Nonce, now.Add(15*time.Second)); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("old worker must be rejected, got %v", err)
	}

	l2, err := mgr.Grant("t1", "stage-0", "peer-backup", 30*time.Second, now.Add(15*time.Second))
	if err != nil || l2.Epoch != 2 || l2.Nonce == l1.Nonce {
		t.Fatalf("unexpected retry lease: %+v err=%v", l2, err)
	}
	if _, err := mgr.Complete("t1", "stage-0", "peer-head", l1.Epoch, l1.Nonce, now.Add(20*time.Second)); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("stale Complete must be refused, got %v", err)
	}
	if _, err := mgr.Complete("t1", "stage-0", "peer-backup", l2.Epoch, l2.Nonce, now.Add(20*time.Second)); err != nil {
		t.Fatalf("current owner Complete failed: %v", err)
	}
}

func TestCancelAndRetryCap(t *testing.T) {
	mgr := New(1)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	if _, err := mgr.Grant("t1", "s1", "p1", 10*time.Second, now); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Cancel("t1", "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Grant("t1", "s1", "p2", 10*time.Second, now.Add(1*time.Second)); err != nil {
		t.Fatalf("retry #1 should succeed: %v", err)
	}
	if _, err := mgr.Cancel("t1", "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Grant("t1", "s1", "p3", 10*time.Second, now.Add(2*time.Second)); !errors.Is(err, ErrRetriesExhausted) {
		t.Fatalf("expected ErrRetriesExhausted, got %v", err)
	}
}

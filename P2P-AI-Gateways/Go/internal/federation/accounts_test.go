package federation

import "testing"

func TestValidAcctRev(t *testing.T) {
	sub := "u_abcdefghijklmnopqrstuvwxyz"
	sid := "s_abcdefghijklmnopqrstuvwxyz"
	now := int64(1_700_000_000)

	if !ValidAcctRev(sub, "", now, now) {
		t.Fatal("expected valid account revocation")
	}
	if !ValidAcctRev(sub, sid, now-86400, now) {
		t.Fatal("expected valid session revocation at lower bound")
	}
	if ValidAcctRev("bad", "", now, now) {
		t.Fatal("expected invalid subject rejected")
	}
	if ValidAcctRev(sub, "bad", now, now) {
		t.Fatal("expected invalid sid rejected")
	}
	if ValidAcctRev(sub, "", now-86401, now) || ValidAcctRev(sub, "", now+61, now) {
		t.Fatal("expected out-of-window timestamp rejected")
	}
}

func TestAppendAcctRevBounded(t *testing.T) {
	var q []AcctRev
	for i := int64(1); i <= 4; i++ {
		q = AppendAcctRev(q, AcctRev{Sub: "u_a", At: i}, 2)
	}
	if len(q) != 2 || q[0].At != 3 || q[1].At != 4 {
		t.Fatalf("unexpected queue: %+v", q)
	}
}

func TestClampAcctSince(t *testing.T) {
	now := int64(1000)
	if got := ClampAcctSince(500, 500, now, true); got != 501 {
		t.Fatalf("expected 501 when more and stalled, got %d", got)
	}
	if got := ClampAcctSince(500, 0, now, false); got != now {
		t.Fatalf("expected fallback to now on 0, got %d", got)
	}
	if got := ClampAcctSince(500, now+120, now, false); got != now {
		t.Fatalf("expected fallback to now on future cursor, got %d", got)
	}
	if got := ClampAcctSince(500, 900, now, false); got != 900 {
		t.Fatalf("expected 900 preserved, got %d", got)
	}
}

func TestAcctDedupKey(t *testing.T) {
	got := AcctDedupKey("aud", "sub", "sid", 42)
	if got != "aud|sub|sid|42" {
		t.Fatalf("unexpected key %q", got)
	}
}

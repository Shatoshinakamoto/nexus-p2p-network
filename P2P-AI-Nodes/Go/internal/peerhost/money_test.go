package peerhost

// Tests of DSV-81: signed prices, the owner's limit, and a statement that owes nothing for a day without a passed check.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPricesAreSignedForOneOwnerAndATime(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_800_000_000, 0)
	good := signPrices(key, "aa", Prices{5, 7}, now)
	if err := good.Verify(pub, "aa", now); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*SignedPrices){
		"price":    func(s *SignedPrices) { s.GiBDay = 4 },
		"traffic":  func(s *SignedPrices) { s.GiBSent = 0 },
		"owner":    func(s *SignedPrices) { s.Owner = "bb" },
		"longer":   func(s *SignedPrices) { s.Until++ },
		"negative": func(s *SignedPrices) { s.GiBDay = -1 },
		"format":   func(s *SignedPrices) { s.Format = "x" },
		"no sign":  func(s *SignedPrices) { s.Signature = "" },
	} {
		s := good
		if mod(&s); s.Verify(pub, "aa", now) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if good.Verify(other, "aa", now) == nil || good.Verify(pub, "bb", now) == nil {
		t.Error("the price of another provider or for another owner was accepted")
	}
	if good.Verify(pub, "aa", now.Add(32*24*time.Hour)) == nil || good.Verify(pub, "aa", now.Add(-2*time.Hour)) == nil {
		t.Error("a price outside its time was accepted")
	}
}

// day moves the owner's clock.
func moveTo(h *Home, day string) {
	at, err := time.Parse(dayText, day)
	if err != nil {
		panic(err)
	}
	h.now = func() time.Time { return at.Add(12 * time.Hour) }
}

func TestOnlyCheckedDaysAreOwed(t *testing.T) {
	ctx, h := context.Background(), newHome(t)
	first := time.Now().UTC().Format(dayText)
	base, _ := time.Parse(dayText, first)
	at := func(n int) string { return base.AddDate(0, 0, n).Format(dayText) }
	clock := base.Add(12 * time.Hour)
	r := startRig(t, func(o *ProviderOptions) {
		o.Prices = Prices{GiBDay: 1_000_000, GiBSent: 0}
		o.Now = func() time.Time { return clock }
	}, h)
	setDay := func(n int) { moveTo(h, at(n)); clock = base.AddDate(0, 0, n).Add(12 * time.Hour) }
	setDay(0)
	setProviders(t, h, 1, r)
	if _, err := h.Put("big", bytes.NewReader(bytes.Repeat([]byte("x"), 8<<20))); err != nil {
		t.Fatal(err)
	}
	c := h.Connector(nil)

	// The limit is zero until the owner sets it: nothing is sent and nothing is owed.
	rs, err := h.Push(ctx, c)
	if err != nil || rs[0].OK || !strings.Contains(rs[0].Error, "your limit is $0.000000") || rs[0].Sent != 0 {
		t.Fatalf("a price above the limit was accepted: %+v %v", rs, err)
	}
	p, _ := h.Providers()
	p.Limit = Prices{GiBDay: 1_000_000}
	if err := h.SetProviders(p); err != nil {
		t.Fatal(err)
	}
	rs, err = h.Push(ctx, c)
	allOK(t, rs, err)

	check := func(n int) []Report {
		setDay(n)
		rs, err := h.Check(ctx, c, 3)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	allOK(t, check(0), nil)
	allOK(t, check(0), nil) // twice on one day is one day
	allOK(t, check(1), nil)
	// Day 2: no check. Day 3: the provider lost everything after a good check, so the day fails.
	allOK(t, check(3), nil)
	held, err := filepath.Glob(filepath.Join(r.dir, "a", blockDir, "*"))
	if err != nil || len(held) == 0 {
		t.Fatal("no blocks", err)
	}
	keep := map[string][]byte{}
	for _, f := range held {
		keep[f], _ = os.ReadFile(f)
		_ = os.WriteFile(f, []byte("junk"), 0o600)
	}
	if rs := check(3); rs[0].OK {
		t.Fatal("lost blocks passed the check")
	}
	for f, b := range keep {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Day 4: the price goes up above the limit.
	r.p.opt.Prices.GiBDay = 2_000_000
	allOK(t, check(4), nil)
	setDay(6)
	recs, err := h.Records(30)
	if err != nil || len(recs) != 1 || recs[0].First != at(0) || recs[0].Last != at(4) || recs[0].Checks != 6 || recs[0].Failed != 1 {
		t.Errorf("records: %+v %v", recs, err)
	}
	if recs, _ = h.Records(3); recs[0].Checks != 1 || recs[0].First != at(0) {
		t.Errorf("records of three days: %+v", recs)
	}
	bills, err := h.Bills("", "", true)
	if err != nil || len(bills) != 1 {
		t.Fatalf("%+v %v", bills, err)
	}
	b := bills[0]
	// Two days of a little more than 8 MiB at $1 a GiB-day: 2 * 8/1024 dollars.
	if b.Paid != 2 || b.Failed != 1 || b.OverLimit != 1 || b.Unchecked != 2 || b.TotalUSD < 15_625 || b.TotalUSD > 15_800 || b.SentUSD != 0 {
		t.Fatalf("wrong statement: %+v", b)
	}
	if len(b.Days) != 4 || b.Days[0].Checks != 2 || b.Days[0].Price.Verify(r.peer.Key, h.DeviceKey(), base.Add(12*time.Hour)) != nil {
		t.Fatalf("the days do not prove the statement: %+v", b.Days)
	}
	if one, err := h.Bills(at(1), at(1), false); err != nil || one[0].Paid != 1 || one[0].Unchecked != 0 || one[0].Days != nil {
		t.Fatalf("one day: %+v %v", one, err)
	}
	if _, err := h.Bills("yesterday", "", false); err == nil {
		t.Error("a bad day was accepted")
	}
}

func TestTrafficIsCountedByTheOwner(t *testing.T) {
	ctx, h := context.Background(), newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Prices = Prices{GiBSent: 1 << 20} }, h)
	setProviders(t, h, 1, r)
	p, _ := h.Providers()
	p.Limit = Prices{GiBSent: 1 << 20}
	if err := h.SetProviders(p); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Put("f", bytes.NewReader(bytes.Repeat([]byte("y"), 3<<20))); err != nil {
		t.Fatal(err)
	}
	c := h.Connector(nil)
	rs, err := h.Push(ctx, c)
	allOK(t, rs, err)
	rs, err = h.Check(ctx, c, 1)
	allOK(t, rs, err)
	held, _ := h.store.List()
	for _, b := range held {
		if b.CID.Codec == 0x55 {
			h.store.Remove(b.CID)
		}
	}
	cl := c.NewClient(r.peer)
	defer cl.Close()
	if err := h.Fetch(ctx, "f", filepath.Join(t.TempDir(), "out"), []*Client{cl}); err != nil {
		t.Fatal(err)
	}
	today := h.now().UTC().Format(dayText)
	bills, err := h.Bills(today, today, false)
	if err != nil || len(bills) != 1 || bills[0].SentUSD < 3<<10 || bills[0].SentUSD > 6<<10 || bills[0].StorageUSD != 0 {
		t.Fatalf("%+v %v", bills, err)
	}
}

func TestFreeProviderAndLowestPriceOfTheDay(t *testing.T) {
	price := func(n int64) *SignedPrices { return &SignedPrices{Prices: Prices{GiBDay: n}} }
	d := Day{}
	d.addPrice(price(5), false)
	d.Checks++
	d.addPrice(price(9), false)
	if d.Price.GiBDay != 5 {
		t.Error("a price was raised within a day")
	}
	d.addPrice(price(3), false)
	if d.Price.GiBDay != 3 {
		t.Error("the lower price does not count")
	}
	d.addPrice(nil, false)
	d.addPrice(price(3), false)
	if d.Price != nil {
		t.Error("a day that was free is not free any more")
	}
}

package peerhost

// money.go -- DSV-81: what a provider asks for storage, and what an owner owes for the days on which its checks passed.
//
// Purpose: a provider signs its prices for one owner. The owner sets a limit first; a provider that asks more gets nothing
// new. Every check of the owner is written down per day, and a day is owed only when it was checked and every check of it
// passed. The result is a statement. No money moves here: this program knows no wallet and pays nobody.
//
//	provider: settings "prices": {"gib_day_micro_usd": 500, "gib_sent_micro_usd": 2000}   (0 or absent: free)
//	owner:    p2phost provider limit GIB_DAY,GIB_SENT     p2phost bill
//
// Inputs / trust boundary: prices come from a provider and are UNTRUSTED until their signature, the owner's key, their dates
// and their size are checked.
//
// Security controls:
//   - A price is signed over a domain of its own, for one owner and for a time: it cannot be shown to another owner, or be
//     used as another kind of record (CWE-345, CWE-294).
//   - The default limit is zero, so nobody owes anything without having asked for it (deny by default).
//   - What counts is what the owner measured: blocks that came back right and the bytes of the owner's own list, never the
//     provider's claim (CWE-345). An unchecked day is not owed.
//   - Sums use big numbers and cannot wrap around (CWE-190). The history is bounded (CWE-770).
//
// Dependencies: standard library; fleet.LockFile of this module, because the gateway and the command can check at once.

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

const (
	priceFormat   = "nexus-host-price-v1"
	priceDomain   = "NEXUS-HOST-PRICE-v1\x00"
	priceDays     = 31
	maxPrice      = int64(1_000_000_000) // 1000 USD for one GiB: a typing mistake, not a price
	statementFile = "statement.json"
	statementDays = 400 // kept
	dayText       = "2006-01-02"
)

// Prices are in millionths of a US dollar. Zero is free.
type Prices struct {
	GiBDay  int64 `json:"gib_day_micro_usd"`  // one GiB kept for one day
	GiBSent int64 `json:"gib_sent_micro_usd"` // one GiB sent to the owner
}

func (p Prices) valid() bool {
	return p.GiBDay >= 0 && p.GiBSent >= 0 && p.GiBDay <= maxPrice && p.GiBSent <= maxPrice
}

// within says whether p asks no more than limit.
func (p Prices) within(limit Prices) bool {
	return p.GiBDay <= limit.GiBDay && p.GiBSent <= limit.GiBSent
}

// SignedPrices is a provider's offer to one owner.
type SignedPrices struct {
	Format   string `json:"format"`
	Provider string `json:"provider"`
	Owner    string `json:"owner"`
	Prices
	From      int64  `json:"from"`
	Until     int64  `json:"until"`
	Signature string `json:"signature"`
}

func (s SignedPrices) text() []byte {
	return fmt.Appendf(nil, "%s%s\n%s\n%s\n%d\n%d\n%d\n%d", priceDomain, s.Format, s.Provider, s.Owner, s.GiBDay, s.GiBSent, s.From, s.Until)
}

// signPrices makes the offer of the provider with key to owner (64 hex characters).
func signPrices(key ed25519.PrivateKey, owner string, p Prices, now time.Time) SignedPrices {
	s := SignedPrices{Format: priceFormat, Provider: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Owner: owner, Prices: p,
		From: now.Unix(), Until: now.Unix() + priceDays*daySeconds}
	s.Signature = hex.EncodeToString(ed25519.Sign(key, s.text()))
	return s
}

// Verify checks that provider made this offer to owner and that it holds now.
func (s SignedPrices) Verify(provider ed25519.PublicKey, owner string, now time.Time) error {
	sig, err := hex.DecodeString(s.Signature)
	n := now.Unix()
	switch {
	case err != nil || s.Format != priceFormat || !s.valid() || s.Provider != hex.EncodeToString(provider) || s.Owner != owner:
		return errors.New("the provider's price is not valid")
	case s.From > n+3600 || s.Until <= n || s.Until-s.From > priceDays*daySeconds: // an hour for clocks that differ
		return errors.New("the provider's price has ended, or its clock is wrong")
	case !ed25519.Verify(provider, s.text(), sig):
		return errors.New("the provider's price is not signed by it")
	}
	return nil
}

// Day is what the owner saw of one provider on one day (UTC).
type Day struct {
	Day    string        `json:"day"`
	Checks int           `json:"checks"`
	Failed int           `json:"failed,omitempty"`
	Bytes  int64         `json:"bytes"`         // kept at every check of the day: the smallest
	Got    int64         `json:"got,omitempty"` // bytes it sent to the owner
	Price  *SignedPrices `json:"price,omitempty"`
	Over   bool          `json:"over_limit,omitempty"` // it asked more than the owner's limit
}

// statement is the file: days by provider key, oldest first.
type statement struct {
	Days map[string][]Day `json:"days"`
}

// noteDay changes today's row of a provider.
func (h *Home) noteDay(provider string, f func(*Day)) error {
	unlock, err := fleet.LockFile(filepath.Join(h.dir, "statement.lock"), 5*time.Second)
	if err != nil {
		return errors.New("the statement is in use by another program")
	}
	defer unlock()
	st := statement{Days: map[string][]Day{}}
	if err := h.load(statementFile, &st); err != nil {
		return err
	}
	if st.Days == nil {
		st.Days = map[string][]Day{}
	}
	today := h.now().UTC().Format(dayText)
	rows := st.Days[provider]
	if len(rows) == 0 || rows[len(rows)-1].Day != today {
		rows = append(rows, Day{Day: today})
	}
	f(&rows[len(rows)-1])
	st.Days[provider] = rows[max(0, len(rows)-statementDays):]
	return h.save(statementFile, st)
}

// offer asks a provider for its price. It returns nil for a free provider, and an error when the price is not valid or above
// the owner's limit.
func (h *Home) offer(price *SignedPrices, p Peer, limit Prices) (*SignedPrices, error) {
	if price == nil || price.Prices == (Prices{}) {
		return nil, nil
	}
	if err := price.Verify(p.Key, h.DeviceKey(), h.now()); err != nil {
		return nil, err
	}
	if !price.within(limit) {
		return price, &PriceError{Asked: price.Prices, Limit: limit}
	}
	return price, nil
}

// PriceError says that a provider asks more than the owner allows.
type PriceError struct{ Asked, Limit Prices }

func (e *PriceError) Error() string {
	return fmt.Sprintf("the provider asks %s for a GiB kept a day and %s for a GiB sent; your limit is %s and %s. Nothing new was sent",
		usd(e.Asked.GiBDay), usd(e.Asked.GiBSent), usd(e.Limit.GiBDay), usd(e.Limit.GiBSent))
}

// usd shows millionths of a dollar.
func usd(micro int64) string { return fmt.Sprintf("$%d.%06d", micro/1_000_000, micro%1_000_000) }

// noteCheck writes down the result of one check.
func (h *Home) noteCheck(p Peer, ok bool, bytes, got int64, price *SignedPrices, over bool) error {
	return h.noteDay(p.KeyHex(), func(d *Day) {
		d.Got += got
		d.addPrice(price, over)
		if d.Checks++; !ok {
			d.Failed++
		}
		if d.Checks == 1 || bytes < d.Bytes {
			d.Bytes = bytes
		}
	})
}

// noteGot writes down what the providers behind cs have sent since the last time. A statement that cannot be written does not
// stop a download: the owner owes a little less then, never more.
func (h *Home) noteGot(cs []*Client) {
	for _, c := range cs {
		if n := c.got.Swap(0); n > 0 {
			_ = h.noteDay(c.Peer.KeyHex(), func(d *Day) { d.Got += n })
		}
	}
}

// addPrice keeps the lowest price of the day: a provider cannot raise it for a day that has begun.
func (d *Day) addPrice(p *SignedPrices, over bool) {
	switch {
	case p == nil:
		if d.Checks > 0 { // it was free at one moment of the day
			d.Price, d.Over = nil, false
		}
	case over:
		d.Over = d.Over || d.Price == nil
	case d.Price == nil && d.Checks == 0 || d.Price != nil && p.GiBDay <= d.Price.GiBDay && p.GiBSent <= d.Price.GiBSent:
		d.Price, d.Over = p, false
	}
}

// Bill is what one provider is owed for a time.
type Bill struct {
	Provider   string `json:"provider"`
	Paid       int    `json:"days_passed"`      // days that count
	Failed     int    `json:"days_failed"`      // a check failed: not owed
	Unchecked  int    `json:"days_not_checked"` // nobody checked: not owed
	OverLimit  int    `json:"days_over_limit"`  // it asked more than was agreed: not owed
	GiBDays    string `json:"gib_days"`
	GiBSent    string `json:"gib_sent"`
	StorageUSD int64  `json:"storage_micro_usd"`
	SentUSD    int64  `json:"sent_micro_usd"`
	TotalUSD   int64  `json:"total_micro_usd"`
	Days       []Day  `json:"days,omitempty"`
}

// Bills adds up the days from first to last (UTC, "2006-01-02", both included; empty: everything until yesterday). Today is not
// over, so it is counted only when last names it. details keeps the days, with the signed prices, for a disagreement.
func (h *Home) Bills(first, last string, details bool) ([]Bill, error) {
	yesterday := h.now().UTC().Add(-24 * time.Hour).Format(dayText)
	if last == "" {
		last = yesterday
	}
	for _, s := range []string{first, last} {
		if _, err := time.Parse(dayText, s); s != "" && err != nil {
			return nil, errors.New("a day is written like 2026-12-31")
		}
	}
	st := statement{}
	if err := h.load(statementFile, &st); err != nil {
		return nil, err
	}
	out := []Bill{}
	for provider, all := range st.Days {
		rows := slices.DeleteFunc(slices.Clone(all), func(d Day) bool { return d.Day < first || d.Day > last })
		if len(rows) == 0 {
			continue
		}
		b := Bill{Provider: provider}
		storage, sent, gibDays, gibSent := new(big.Int), new(big.Int), new(big.Int), new(big.Int)
		for _, d := range rows {
			switch {
			case d.Checks == 0:
				b.Unchecked++
				continue
			case d.Failed > 0:
				b.Failed++
				continue
			case d.Over && d.Price == nil:
				b.OverLimit++
				continue
			}
			b.Paid++
			gibDays.Add(gibDays, big.NewInt(d.Bytes))
			gibSent.Add(gibSent, big.NewInt(d.Got))
			if d.Price != nil {
				storage.Add(storage, new(big.Int).Mul(big.NewInt(d.Bytes), big.NewInt(d.Price.GiBDay)))
				sent.Add(sent, new(big.Int).Mul(big.NewInt(d.Got), big.NewInt(d.Price.GiBSent)))
			}
		}
		// Days without any row are days without a check.
		from, _ := time.Parse(dayText, rows[0].Day)
		to, _ := time.Parse(dayText, min(last, max(yesterday, rows[len(rows)-1].Day)))
		b.Unchecked += max(0, int(to.Sub(from).Hours()/24)+1-len(rows))
		b.GiBDays, b.GiBSent = gib(gibDays), gib(gibSent)
		var ok1, ok2 bool
		b.StorageUSD, ok1 = perGiB(storage)
		b.SentUSD, ok2 = perGiB(sent)
		if b.TotalUSD = b.StorageUSD + b.SentUSD; !ok1 || !ok2 || b.TotalUSD < 0 {
			return nil, errors.New("a sum is too large to be right")
		}
		if details {
			b.Days = rows
		}
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b Bill) int { return strings.Compare(a.Provider, b.Provider) })
	return out, nil
}

var oneGiB = big.NewInt(1 << 30)

// perGiB turns bytes times price into millionths of a dollar, rounded up once at the end.
func perGiB(n *big.Int) (int64, bool) {
	q := new(big.Int).Add(n, new(big.Int).Sub(oneGiB, big.NewInt(1)))
	q.Div(q, oneGiB)
	return q.Int64(), q.IsInt64()
}

// gib shows bytes as GiB with six decimals.
func gib(n *big.Int) string { return new(big.Rat).SetFrac(n, oneGiB).FloatString(6) }

// Record is what the owner has measured of one provider: how often its checks passed.
type Record struct {
	Provider string `json:"provider"` // key
	First    string `json:"first"`    // first day with a check
	Last     string `json:"last"`
	Checks   int    `json:"checks"`
	Failed   int    `json:"failed"`
	Prices          // of the last day; zero: free
}

// Records adds up the checks of the last days (1 to statementDays) for every provider that is still in use.
func (h *Home) Records(days int) ([]Record, error) {
	st := statement{}
	if err := h.load(statementFile, &st); err != nil {
		return nil, err
	}
	ps, err := h.Providers()
	if err != nil {
		return nil, err
	}
	since := h.now().UTC().AddDate(0, 0, 1-days).Format(dayText)
	out := []Record{}
	for _, name := range ps.Peers {
		p, err := ParsePeer(name)
		if err != nil {
			return nil, err
		}
		r := Record{Provider: p.KeyHex()}
		for _, d := range st.Days[r.Provider] {
			if d.Checks == 0 {
				continue
			}
			if r.First == "" { // its age counts from the first day of all
				r.First = d.Day
			}
			if d.Day < since {
				continue
			}
			r.Last, r.Checks, r.Failed, r.Prices = d.Day, r.Checks+d.Checks, r.Failed+d.Failed, Prices{}
			if d.Price != nil {
				r.Prices = d.Price.Prices
			}
		}
		out = append(out, r)
	}
	return out, nil
}

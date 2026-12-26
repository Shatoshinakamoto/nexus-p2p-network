package gateway

// train_credits.go -- credits for LoRA training on the board (train_board.go, row LTS-6; feature page
// docs/features/training-board.md section "Credits"). No money: the credits of credits.go only.
//
// Purpose: a job may name the most credits its requester spends (`price_cap`), and a provider's offer names what it
// asks for an adapter. The board only moves credits from one to the other; it never makes any.
//
//	job arrives with a price cap      the cap is taken from the poster's balance and held (refused when it is not there)
//	verdict "accepted"                the provider's price goes to the key of its offer as pending credit
//	adapter fetched, no verdict       the same after seven days: whoever takes the adapter and stays silent, pays
//	verdict "rejected", no adapter    nothing is paid
//	nothing is left to wait for       the rest goes back to the poster
//
// Inputs / trust boundaries: prices and verdicts come from records whose signatures and rules the board checked; the
// paying key is the key that posted the job, so nobody can spend another key's credits.
//
// Security controls: no reward from nothing (a transfer, so two keys of one person gain nothing by working for each
// other), CWE-362 (the ledger's own lock or Redis transaction books each change; the board's lock keeps a claim from
// being paid twice), CWE-20 (amounts are bounded by what is held), CWE-636 (when the ledger cannot book now, the amount
// stays held and the next sweep tries again), NIST AU-2 (one log line per booking).
// Limits: a requester can reject a good adapter; its signed verdict stays readable, and providers may turn it down.
// Dependencies: Go standard library; credits.go.

import (
	"log"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	trainPaid   = "paid"
	trainUnpaid = "unpaid"
	// trainSilent is how long a requester may take for its verdict once it fetched the adapter.
	trainSilent = 7 * 24 * time.Hour
)

// trainHold is the credits held for one job.
type trainHold struct {
	Payer  string `json:"payer"` // key id
	Held   int64  `json:"held"`
	Closed bool   `json:"closed,omitempty"`
}

// holdLocked takes the price cap of an arriving job from the poster's credits. Other records pass.
func (b *trainBoard) holdLocked(rec *trainRecord, k *APIKey) *apiErr {
	if rec.kind != sharepkg.LoraJobFormat || rec.dist.PriceCap == 0 {
		return nil
	}
	if b.ledger == nil {
		return newErr(409, "this gateway has no credits; post the job with a price cap of 0", "credits_off")
	}
	// SECURITY: the poster pays with its own balance, all of it at once or not at all (CWE-362).
	if !b.ledger.reserve(k.ID, rec.dist.PriceCap) {
		return newErr(402, "the key does not have enough credits for this price cap", "not_enough_credits")
	}
	// SECURITY: the ledger file is written now and not with the next maintenance round. Otherwise a crash in between
	// would bring back a balance whose credits the board still holds, and give them out twice (CWE-362).
	b.ledger.save()
	b.money[rec.CID] = &trainHold{Payer: k.ID, Held: rec.dist.PriceCap}
	return nil
}

// settleLocked pays and gives back what is due for a job at now, and reports whether anything changed.
func (b *trainBoard) settleLocked(job *trainRecord, now time.Time) bool {
	if job == nil || job.kind != sharepkg.LoraJobFormat {
		return false
	}
	m, changed, waiting, paid := b.money[job.CID], false, false, false
	for _, c := range b.threads[job.CID] {
		if c.kind != sharepkg.LoraClaimFormat {
			continue
		}
		if c.End == "" {
			switch b.dueLocked(c, now) {
			case trainPaid:
				if !b.payLocked(m, c) {
					waiting = true // the ledger cannot book now; the next sweep tries again
					continue
				}
				c.End, changed = trainPaid, true
			case trainUnpaid:
				c.End, changed = trainUnpaid, true
			default:
				waiting = true
			}
		}
		paid = paid || c.End == trainPaid
	}
	if m == nil || m.Closed || waiting || (!paid && !b.pastLocked(job.dist.ExpiresAt)) {
		b.saveLedger(changed)
		return changed
	}
	if b.refundLocked(m) {
		m.Closed, changed = true, true
	}
	b.saveLedger(changed)
	return changed
}

// saveLedger writes the ledger file after a booking, for the reason given in holdLocked.
func (b *trainBoard) saveLedger(changed bool) {
	if changed && b.ledger != nil {
		b.ledger.save()
	}
}

// dueLocked decides one claim: paid, unpaid, or "" while its outcome is open.
func (b *trainBoard) dueLocked(c *trainRecord, now time.Time) string {
	since := func(ms int64) time.Duration { return now.Sub(time.UnixMilli(ms)) }
	result, verdict := b.resultLocked(c)
	switch {
	case verdict != nil && verdict.dist.Kept:
		return trainPaid
	case verdict != nil, result != nil && !result.dist.Kept:
		return trainUnpaid
	case result != nil && c.Taken != 0 && since(c.Taken) >= trainSilent:
		return trainPaid
	case result != nil && c.Taken == 0 && since(result.At) >= trainKeepFiles:
		return trainUnpaid // never collected
	case result == nil && !b.workingLocked(c):
		return trainUnpaid
	}
	return ""
}

// payLocked books a claim's price as pending credit of its key, out of what is held for the job.
func (b *trainBoard) payLocked(m *trainHold, c *trainRecord) bool {
	if m == nil || b.ledger == nil {
		return true
	}
	amount := min(c.Price, m.Held)
	if amount <= 0 {
		return true
	}
	if !b.ledger.training(c.By, "train:"+c.signer[:48], amount) {
		return false
	}
	m.Held -= amount
	log.Printf("training board: %d tokens of pending credit for key %s (claim %s)", amount, c.By, c.CID)
	return true
}

// refundLocked gives what is still held back to the poster of the job.
func (b *trainBoard) refundLocked(m *trainHold) bool {
	if m.Held <= 0 || b.ledger == nil {
		m.Held = 0
		return true
	}
	if !b.ledger.refund(m.Payer, m.Held) {
		return false
	}
	log.Printf("training board: %d tokens given back to key %s", m.Held, m.Payer)
	m.Held = 0
	return true
}

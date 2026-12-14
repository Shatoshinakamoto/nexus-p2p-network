// credits_shared.go -- the contribution ledger shared by gateway replicas through Redis (PRC-B-32; feature page
// docs/features/contributor-credits.md section 2.1, design docs/public-network.md section 6).
//
// Purpose: before this file, GATEWAY_CREDITS was refused with GATEWAY_REDIS_URL, because each replica kept its own
// ledger and a contributor's balance could be spent once per replica. Now, with Redis configured, the ledger lives in
// Redis and every replica reads and writes the same records.
//
// Redis layout (P = the configured prefix; names are fixed or hashed, never raw request data):
//
//	P:credits:rec:<h(key id)>    STRING  one contributor record as JSON (contribRecord, credits.go)
//	P:credits:keys               SET     every contributor key id with a record (bounded by maxContributors)
//	P:credits:node:<h(node)>     SET     contributor key ids holding pending credit of that node (for void); expires
//	                                     a day after the holding period, refreshed on every add
//
// How a change works: WATCH the record, GET it, run the same Go code as local mode on the decoded copy, then
// MULTI/SET/SADD/EXEC. When another replica changed the record in between, EXEC fails and the change is retried (at
// most sharedCreditRetries times). All keys share the deployment's prefix, so in cluster mode they are in one hash
// slot (shared.go clusterPrefix) and the transaction is allowed.
//
// Security controls:
//   - CWE-362 (race): optimistic transactions on one record; a balance is taken once, whichever replica serves.
//   - CWE-636 (fail closed): a Redis error never lets a request past its cap (cover answers false) and books no
//     credit (served/bonus drop the entry, logged). Records read back are checked like the ledger file (validRecord),
//     so a tampered record is ignored rather than trusted (CWE-20, CWE-345).
//   - CWE-770 / CWE-400: at most maxContributors records (SCARD of the key set), records read at most
//     maxSharedCreditRecordBytes, node index sets expire.
//   - CWE-74: key ids and node names reach Redis key names only hashed (SharedState.name).
//   - CWE-532: Redis errors are logged through sanitizeRedisErr (no URL or password).
//
// Dependencies: github.com/redis/go-redis/v9, already used by shared.go.
package gateway

import (
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// sharedCreditRetries bounds the optimistic retries of one change (CWE-400); contention on one contributor's
	// record is rare (two replicas finishing that contributor's requests in the same few milliseconds).
	sharedCreditRetries = 8
	// maxSharedCreditRecordBytes bounds one record read from Redis. A full record (1000 pending entries) is ~80 KiB.
	maxSharedCreditRecordBytes = 256 << 10
)

func (s *SharedState) creditKeysSet() string            { return s.prefix + ":credits:keys" }
func (s *SharedState) creditRecKey(key string) string   { return s.name("credits:rec", key) }
func (s *SharedState) creditNodeKey(node string) string { return s.name("credits:node", node) }

// useShared moves the ledger to Redis. SECURITY: refused while the ledger holds records in memory (a file ledger was
// loaded), so two sources never disagree about a balance (Config.Validate also refuses GATEWAY_CREDITS_FILE with Redis).
func (l *creditLedger) useShared(s *SharedState) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.recs) > 0 {
		return errors.New("the credits ledger already holds local records; it cannot also use Redis")
	}
	l.sh = s
	return nil
}

func (l *creditLedger) sharedOn() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sh != nil
}

// validRecord applies the ledger file's checks (credits.go load) to one record read from Redis (CWE-20).
func validRecord(r *contribRecord) bool {
	if r == nil {
		return false
	}
	ok := r.Balance >= 0 && r.Earned >= 0 && r.Spent >= 0 && r.Voided >= 0 && r.Bonus >= 0 && r.NexusSaved >= 0 &&
		len(r.Pending) <= maxPendingCredits && len(r.Months) <= 12 && len(r.Charged) <= maxChargedMonths
	for _, p := range r.Pending {
		ok = ok && p.Tokens >= 0 && len(p.Node) <= 64
	}
	if r.Months == nil {
		r.Months = map[string]*contribMonth{}
	}
	if r.Charged == nil {
		r.Charged = map[string]int64{}
	}
	return ok
}

// decodeRecord parses a record read from Redis; nil when it is too big or invalid.
func decodeRecord(b []byte) *contribRecord {
	if len(b) > maxSharedCreditRecordBytes {
		return nil
	}
	var r contribRecord
	if json.Unmarshal(b, &r) != nil || !validRecord(&r) {
		return nil
	}
	return &r
}

// sharedGetLocked reads key's record from Redis; nil when it has none, or on any error (logged). Caller holds l.mu.
func (l *creditLedger) sharedGetLocked(key string) *contribRecord {
	ctx, cancel := l.sh.ctx()
	defer cancel()
	b, err := l.sh.c.Get(ctx, l.sh.creditRecKey(key)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil
	}
	if err != nil {
		log.Printf("gateway: shared credits read failed (%s)", sanitizeRedisErr(err))
		return nil
	}
	r := decodeRecord(b)
	if r == nil {
		log.Printf("gateway: a shared credits record is invalid; it is ignored")
	}
	return r
}

// sharedUpdateLocked is update (credits.go) in shared mode: one optimistic transaction on key's record. Caller holds
// l.mu (which only orders this replica's own changes; other replicas are ordered by WATCH).
func (l *creditLedger) sharedUpdateLocked(key string, create bool, nodes []string, fn func(r *contribRecord, now int64)) bool {
	recKey := l.sh.creditRecKey(key)
	ran := false
	txf := func(tx *redis.Tx) error {
		ran = false
		ctx, cancel := l.sh.ctx()
		defer cancel()
		b, err := tx.Get(ctx, recKey).Bytes()
		var r *contribRecord
		switch {
		case errors.Is(err, redis.Nil):
			if !create {
				return nil
			}
			// SECURITY: bounded number of contributors (CWE-770), as in local mode.
			n, err := tx.SCard(ctx, l.sh.creditKeysSet()).Result()
			if err != nil {
				return err
			}
			if n >= maxContributors {
				return nil
			}
			r = &contribRecord{Months: map[string]*contribMonth{}, Charged: map[string]int64{}}
		case err != nil:
			return err
		default:
			if r = decodeRecord(b); r == nil {
				// SECURITY: a tampered or damaged record is never trusted nor overwritten blindly (CWE-345).
				return errInvalidSharedRecord
			}
		}
		fn(r, l.now().Unix())
		ran = true
		out, err := json.Marshal(r)
		if err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(p redis.Pipeliner) error {
			p.Set(ctx, recKey, out, 0)
			p.SAdd(ctx, l.sh.creditKeysSet(), key)
			// Node index (for void): kept a day past the holding period after the newest pending credit.
			ttl := time.Duration(l.holdSec+86400) * time.Second
			for _, nd := range nodes {
				if nd == "" {
					continue
				}
				p.SAdd(ctx, l.sh.creditNodeKey(nd), key)
				p.Expire(ctx, l.sh.creditNodeKey(nd), ttl)
			}
			return nil
		})
		return err
	}
	for i := 0; i < sharedCreditRetries; i++ {
		ctx, cancel := l.sh.ctx()
		err := l.sh.c.Watch(ctx, txf, recKey)
		cancel()
		if err == nil {
			return ran
		}
		if errors.Is(err, redis.TxFailedErr) {
			continue // another replica changed the record first: read it again
		}
		if errors.Is(err, errInvalidSharedRecord) {
			log.Printf("gateway: a shared credits record is invalid; the change is dropped")
		} else {
			log.Printf("gateway: shared credits write failed (%s); the change is dropped", sanitizeRedisErr(err))
		}
		return false
	}
	log.Printf("gateway: shared credits record busy after %d tries; the change is dropped", sharedCreditRetries)
	return false
}

var errInvalidSharedRecord = errors.New("invalid shared credits record")

// sharedKeysOfNode lists the contributor key ids that may hold pending credit of node (the node index).
func (l *creditLedger) sharedKeysOfNode(node string) []string {
	l.mu.Lock()
	sh := l.sh
	l.mu.Unlock()
	ctx, cancel := sh.ctx()
	defer cancel()
	keys, err := sh.c.SMembers(ctx, sh.creditNodeKey(node)).Result()
	if err != nil {
		log.Printf("gateway: shared credits node index read failed (%s); pending credits of a struck node may stay", sanitizeRedisErr(err))
		return nil
	}
	out := keys[:0]
	for _, k := range keys {
		if contributorKeyRe.MatchString(k) { // SECURITY: only well-formed ids from Redis (CWE-20)
			out = append(out, k)
		}
	}
	return out
}

// =============================================================================
// File: internal/benchprov/netjob.go
// Purpose: NBS-36, the statements a provider of a gateway makes for the benchmark peer network. When a lease belongs to a
//
//	job that is known there, the gateway sends the job's signed record along. The provider then signs a claim while it
//	runs its shard, and a part record that says which part of the job its result is. The gateway hands them on, so other
//	peers don't run the shard again and whoever posted the job can put the shards together.
//
// Inputs / trust boundaries: the job record comes from the gateway and is UNTRUSTED.
// Outputs: signed records for the gateway's heartbeat and submit routes. Nothing else leaves the computer.
// Security controls (CWE-345, CWE-347, CWE-770; NIST IA-7, SI-10):
//   - CWE-345: the provider's key says only what the provider knows itself: the record must verify and name the test that
//     the lease names (model, benchmark, tier, number of shards), and the result must be signed with the same key. So a
//     gateway can't use a run as evidence for another job.
//   - CWE-770: at most two claims per run, each at most an hour long.
//
// Dependencies: sharepkg (record formats and their checks) and benchnet (time stamps) of this module.
// =============================================================================
package benchprov

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	netClaimFor   = sharepkg.BenchMaxClaimSecs * time.Second
	netClaimRenew = 5 * time.Minute // before the last claim ends
	netClaimMost  = 2               // a third one would no longer keep others away (sharepkg.BenchClaimStalled)
)

// netRun is a leased shard that is also part of a job of the peer network.
type netRun struct {
	key    ed25519.PrivateKey
	job    *sharepkg.BenchJob
	shard  int64
	claims int       // signed so far
	until  time.Time // when the last one ends
	unsent string    // the last one, until the gateway has it
}

// network returns the network side of lease l, or nil when it has none that this provider can speak for. It also notes
// for the runner which item pack the job names.
func (c *Config) network(l *Lease) *netRun {
	if l.NetworkJob == "" {
		return nil
	}
	item, items := l.items()
	raw, err := base64.StdEncoding.DecodeString(l.NetworkJob)
	var j *sharepkg.BenchJob
	if err == nil {
		j, err = sharepkg.VerifyBenchJob(raw, sharepkg.PolicyFromEnv())
	}
	if err != nil || j.ModelCID != l.ModelCID || j.Benchmark != l.Suite || j.Tier != l.Tier || j.Shards != int64(items) {
		c.logf("bench: the peer network job that the gateway names does not fit job %s; it is left out", l.Job)
		return nil
	}
	l.packCID = j.PackCID
	if c.AdvertKey == nil || !(c.Upload || l.UploadRequired) {
		return nil // SECURITY: no claim for a run whose result nobody will see: it would only keep others away (CWE-400)
	}
	return &netRun{key: c.AdvertKey, job: j, shard: int64(item)}
}

func (n *netRun) own() string { return hex.EncodeToString(n.key.Public().(ed25519.PublicKey)) }

// claim returns the claim record for the next heartbeat in base64: a new one when it is time for one, the last one while
// it has not arrived, else "".
func (n *netRun) claim(now time.Time) string {
	if n.claims < netClaimMost && !now.Add(netClaimRenew).Before(n.until) {
		until := now.Add(netClaimFor)
		raw, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": n.job.CID, "shard": n.shard,
			"role": "primary", "node_key": n.own(), "claimed_at": benchnet.Stamp(now), "expires_at": benchnet.Stamp(until)},
			n.key, now.Unix())
		if err == nil {
			n.claims, n.until, n.unsent = n.claims+1, until, base64.StdEncoding.EncodeToString(raw)
		}
	}
	return n.unsent
}

// part returns the part record for the result record raw in base64.
func (n *netRun) part(raw []byte, now time.Time) (string, error) {
	if _, err := shardResult(raw, n.job, n.own()); err != nil {
		return "", err
	}
	rec, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchPartFormat, "job_cid": n.job.CID, "shard": n.shard,
		"role": "primary", "result_cid": sharepkg.CIDOf(raw), "created_at": benchnet.Stamp(now)}, n.key, now.Unix())
	if err != nil {
		return "", errors.New("cannot sign the part record")
	}
	return base64.StdEncoding.EncodeToString(rec), nil
}

// shardResult verifies raw as the result of a run of job j, or of one shard of it, that the holder of key own signed.
func shardResult(raw []byte, j *sharepkg.BenchJob, own string) (*sharepkg.BenchResult, error) {
	r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{})
	switch {
	case err != nil:
		return nil, errors.New("the result was refused (" + err.Error() + ")") // a fixed word
	case r.ProducerKey != own:
		return nil, errors.New("the result is signed with another key")
	case r.ModelCID != j.ModelCID || r.Benchmark != j.Benchmark:
		return nil, errors.New("the result is for another model or benchmark")
	}
	if j.Shards > 1 {
		// Without item scores that make up the value nobody can put the shards together.
		if v, _, ok := sharepkg.BenchCombine([]sharepkg.BenchRun{{Result: r}}); !ok || v-r.ValueMicro > 1 || r.ValueMicro-v > 1 {
			return nil, errors.New("the result of a shard needs item scores whose mean is its value")
		}
	}
	return r, nil
}

// beat is one heartbeat for the lease in ref, with a claim for the peer network when one is due (n may be nil). It
// returns false when the lease is gone.
func (c *Config) beat(ctx context.Context, ref map[string]any, n *netRun) bool {
	body, rec := ref, ""
	if n != nil {
		rec = n.claim(time.Now())
	}
	if rec != "" {
		body = map[string]any{"claim_b64": rec}
		for k, v := range ref {
			body[k] = v
		}
	}
	code, _, err := c.post(ctx, "/v1/bench/leases/heartbeat", body)
	if rec != "" && err == nil && code < 500 && code != http.StatusTooManyRequests {
		n.unsent = "" // it arrived, or this gateway will never take it; then the next heartbeat goes without
	}
	return err != nil || code != http.StatusConflict
}

// =============================================================================
// File: internal/benchprov/swarmrecords.go
// Purpose: what `p2pbench swarm-work` knows of the benchmark peer network (NBS-36): it reads the signed jobs,
//
//	witnesses, claims, results and part records that this machine's nexus-runtime holds (package benchnet), checks
//	each one once, and keeps what it needs for the next pass.
//
// Inputs / trust boundaries: records come from OTHER PEERS and are untrusted until verified here.
// Outputs: verified records for the plan (swarmplan.go).
// Security controls:
//   - CWE-347: the signature and every field are checked before use.
//   - CWE-345 / CWE-770: witnesses, claims, results and part records count, and are fetched, only when an admitted
//     provider signed them, and item scores are kept only for the model and the benchmarks this provider offers, so
//     strangers can't fill the memory.
//
// Dependencies: sharepkg (record rules), benchnet (reading); standard library otherwise.
// =============================================================================
package benchprov

import (
	"context"
	"errors"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// swarmNet is this provider's view of the network, kept between passes.
type swarmNet struct {
	model     string // the view belongs to this model; another model starts a new one
	jobs      benchnet.Kept[sharepkg.BenchJob]
	witnesses benchnet.Kept[sharepkg.BenchWitness]
	claims    benchnet.Kept[sharepkg.BenchClaim]
	results   benchnet.Kept[sharepkg.BenchResult]
	parts     benchnet.Kept[sharepkg.BenchPart]
	noParts   bool // the runtime does not know part records
}

func (n *swarmNet) refused() int {
	return n.jobs.Refused() + n.witnesses.Refused() + n.claims.Refused() + n.results.Refused() + n.parts.Refused()
}

// readClaims reads the claims of admitted providers.
func (n *swarmNet) readClaims(ctx context.Context, c *benchnet.Client, admits func(string) bool, pol sharepkg.Policy) error {
	return n.claims.Read(ctx, c, "claim", benchnet.By(admits), func(raw []byte) (*sharepkg.BenchClaim, error) {
		x, err := sharepkg.VerifyBenchClaim(raw, pol)
		if err != nil || !admits(x.Key) {
			return nil, err
		}
		return x, nil
	})
}

// read reads everything the plan needs. Results come before part records: a producer posts them in this order, so a
// result whose part record is missing here is rarely one shard that looks like a whole run.
func (n *swarmNet) read(ctx context.Context, c *benchnet.Client, admits, suite func(string) bool, own string,
	pol sharepkg.Policy) error {
	if err := n.jobs.Read(ctx, c, "job", nil, func(raw []byte) (*sharepkg.BenchJob, error) {
		return sharepkg.VerifyBenchJob(raw, pol)
	}); err != nil {
		return err
	}
	// SECURITY: only sightings by admitted providers order the queue; with made-up witnesses a job could name an early
	// time and pass everybody else (CWE-345).
	if err := n.witnesses.Read(ctx, c, "witness", benchnet.By(admits), func(raw []byte) (*sharepkg.BenchWitness, error) {
		x, err := sharepkg.VerifyBenchWitness(raw, pol)
		if err != nil || !admits(x.Key) {
			return nil, err
		}
		return x, nil
	}); err != nil {
		return err
	}
	if err := n.readClaims(ctx, c, admits, pol); err != nil {
		return err
	}
	if err := n.results.Read(ctx, c, "result", benchnet.By(admits), func(raw []byte) (*sharepkg.BenchResult, error) {
		r, err := sharepkg.VerifyBenchResult(raw, pol)
		// Own results of any model show which settings our runner uses.
		if err != nil || !admits(r.ProducerKey) || !suite(r.Benchmark) || (r.ModelCID != n.model && r.ProducerKey != own) {
			return nil, err
		}
		return r, nil
	}); err != nil {
		return err
	}
	err := n.parts.Read(ctx, c, "part", benchnet.By(admits), func(raw []byte) (*sharepkg.BenchPart, error) {
		p, err := sharepkg.VerifyBenchPart(raw, pol)
		if err != nil || !admits(p.Key) {
			return nil, err
		}
		return p, nil
	})
	if n.noParts = errors.Is(err, benchnet.ErrKind); n.noParts {
		return nil
	}
	return err
}

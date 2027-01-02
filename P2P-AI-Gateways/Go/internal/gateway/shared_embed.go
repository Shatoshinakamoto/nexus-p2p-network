package gateway

// shared_embed.go -- embeddings on a node that is attached to another gateway replica, without that replica in the
// path (PRC-E-03; docs/features/gateway-replicas.md section 3.5).
//
// Purpose: with GATEWAY_NODE_SESSIONS=failover, chats for such a node already run "home-less"
// (shared_node_failover.go): the replica with the user's request signs the command, queues it in Redis and reads the
// answer from its own stream, so the job survives the crash of the replica that holds the node's session. Embeddings
// did not take part: they were refused for relayed nodes. This file runs the signed `embed` command (node_embed.go)
// the same way.
//
// Inputs / trust boundaries: the request body was validated by parseEmbed or built by the gateway. The node's answer
// is untrusted and read by readEmbedAnswer. Redis is trusted infrastructure, but every record is sealed with
// HMAC-SHA256 under the relay key and checked before use (shared_node_failover.go).
//
// Security controls:
//   - CWE-284 / NIST AC-3: only a peer approved in the shared approvals here; CWE-494: the advertised model digest must
//     match the operator catalog's pin, and the command names that digest, so the node refuses any other model.
//   - CWE-345 / CWE-294: the command is an Ed25519 envelope with expiry and nonce; queue, job and result records are
//     sealed; the result is accepted only from the peer the command was sent to (routeResult, CWE-639).
//   - CWE-400 / CWE-770: bounded input, a job slot from the shared cap, a bounded wait, a result no larger than the
//     normal request body limit, and the stream record is deleted once read.
//   - CWE-636: Redis unavailable means the request goes to the next node, never an unchecked answer.
//
// Dependencies: Go standard library and github.com/redis/go-redis/v9 (through shared_node_failover.go).

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const (
	// nsKindEmbed marks a home-less embeddings job in its record (nsJobRec.Kind).
	nsKindEmbed = "embed"
	// remoteEmbedDims is the vector length assumed when the request names none, to estimate the answer's size. The
	// common embedding models have 384 to 4096.
	remoteEmbedDims = 4096
)

// remoteEmbedFits reports whether the answer to want inputs of dims values, as base64 float32 in JSON, stays below
// limit. The holder reads a command_result of a home-less job with the normal body limit, so a larger request goes to
// another node instead of failing after the work was done.
func remoteEmbedFits(want, dims int, limit int64) bool {
	return int64(want)*(int64(dims)*4*4/3+16)+4096 <= limit
}

// embedRemote runs one embeddings request on the relayed node n. Parameters, results and statuses are those of
// nodeAttach.embedOnAttached.
//
// Preconditions: ns.failover, n.relayHome != "" and n.Embeds; the caller holds the key's slot and counts inflight.
func (ns *nodeSessions) embedRemote(ctx context.Context, n *Node, body Map, want int) ([][]float64, int, int, error) {
	a, peer := ns.a, n.attachPeer
	model, _ := body["model"].(string)
	inputs, _ := body["input"].([]string)
	dims := remoteEmbedDims
	if d, has := body["dimensions"].(int); has {
		dims = d
	}
	total := 0
	for _, s := range inputs {
		total += len(s)
	}
	if len(inputs) != want || want == 0 || total > attachEmbedMaxInputBytes ||
		!remoteEmbedFits(want, dims, a.g.Cfg.MaxBodyBytes) {
		return nil, 0, 404, errors.New("request too large for a node of another replica")
	}
	// SECURITY: defense in depth (CWE-284), and the digest pin (CWE-494), as embedOnAttached.
	if !peerIDRe.MatchString(peer) || !a.approved(peer) {
		return nil, 0, 404, errors.New("node not approved")
	}
	digest := ns.rl.remoteDigest(peer, model)
	if digest == "" {
		return nil, 0, 404, errors.New("model not loaded on node")
	}
	if pin, listed := a.g.Reg.catalog.PinnedDigest(model); !listed || (pin != "" && normDigest(digest) != pin) {
		return nil, 0, 404, errors.New("model digest not allowed")
	}

	timeout, offline := time.Duration(a.g.Cfg.NodeTimeoutSec*float64(time.Second)), a.offlineAfter()
	jobID, cid := randHex(8), randHex(8)
	env := a.sign(Map{"command_id": cid, "type": "embed", "embed": embedCommand(body, inputs, digest)})
	rj := &remoteJob{job: &attachJob{events: make(chan Map, 1)}, res: make(chan Map, 1)}
	ns.mu.Lock()
	if len(ns.jobs) >= remoteJobsMax {
		ns.mu.Unlock()
		return nil, 0, 429, errors.New("relay busy") // SECURITY: bounded home-less jobs (CWE-770)
	}
	ns.jobs[jobID] = rj
	ns.mu.Unlock()
	// Whatever happens, the job's records go: a command not yet taken is then dropped by pullCommands and a late
	// result by routeResult. NODE-SPEC has no cancel for `embed`, so a node that already started finishes for nothing.
	defer func() {
		ns.mu.Lock()
		delete(ns.jobs, jobID)
		ns.mu.Unlock()
		dctx, dcancel := ns.s.ctx()
		defer dcancel()
		_ = ns.s.c.Del(dctx, ns.s.nsJobKey(jobID), ns.s.nsCmdKey(cid)).Err()
	}()

	rec, _ := json.Marshal(nsJobRec{V: 1, Job: jobID, CID: cid, Peer: peer, From: ns.rl.id, Kind: nsKindEmbed})
	ttl := timeout + offline + time.Minute
	sctx, scancel := context.WithTimeout(ctx, 2*time.Second)
	pipe := ns.s.c.TxPipeline()
	pipe.Set(sctx, ns.s.nsJobKey(jobID), ns.seal("njob", ns.s.nsJobKey(jobID), rec), ttl)
	pipe.Set(sctx, ns.s.nsCmdKey(cid), ns.seal("njob", ns.s.nsCmdKey(cid), rec), ttl)
	_, err := pipe.Exec(sctx)
	scancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, 0, context.Canceled
		}
		return nil, 0, 429, errors.New("replica relay unavailable") // Redis, not the node, is at fault
	}
	if !ns.queueCommand(ctx, peer, jobID, cid, env) {
		return nil, 0, 429, errors.New("node busy")
	}

	// SECURITY: bounded wait (CWE-400): the node timeout plus one heartbeat for the command to arrive.
	timer := time.NewTimer(timeout + offline)
	defer timer.Stop()
	check := time.NewTicker(time.Second)
	defer check.Stop()
	// An embeddings job sends no events while it works, so it counts as alive while some replica holds the node. The
	// heartbeat timeout after the last sighting covers the moment between a crash and the takeover.
	seen := time.Now()
	for {
		select {
		case res := <-rj.res:
			return readEmbedAnswer(res, want)
		case <-ctx.Done():
			return nil, 0, 0, context.Canceled
		case <-timer.C:
			return nil, 0, 0, errors.New("node timeout")
		case <-check.C:
			if ns.rl.remotePresent(peer) || a.alive(peer, offline) {
				seen = time.Now()
			} else if time.Since(seen) > offline {
				return nil, 0, 0, errEmbedOffline
			}
		}
	}
}

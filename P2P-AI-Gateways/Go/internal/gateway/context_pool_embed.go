package gateway

// context_pool_embed.go -- dense retrieval for the context pool (ADR-020 point 5): chunk
// embeddings built with a build, and hybrid search (BM25 + cosine, reciprocal rank fusion).
//
// How it works: a build asked with {"embeddings": true, "embed_model": ...} first indexes the
// project, then embeds every chunk that has no vector yet, through the gateway's own embeddings
// path (embedNodes, callEmbed): HTTP nodes only (the gateway's local Ollama and registered HTTP
// nodes), at or above the building key's trust level with no fallback, billed to that key. The
// text of a chunk is read from the project's own blob by byte range after its digest is
// checked, cut to poolEmbedChunkBytes, and never stored again; the pool keeps only the
// quantized vectors (contextpool/vectors.go). A search embeds the query with the same model and
// fuses the dense ranking with BM25; without vectors, or when the query cannot be embedded, the
// search is lexical as before.
//
// SECURITY controls:
//   - The builder needs the editor role; the model name is validated, allowed for the key and
//     listed in the operator catalog like any embeddings call (CWE-20, CWE-639, CWE-494).
//   - Vectors are used only for a caller whose own trust level the stored level meets, and only
//     with a model the caller's key may use; otherwise the search is lexical (NIST AC-4).
//   - A query is embedded under the caller's key (rate-limit slots, token metering), at the
//     caller's own level; a failure never fails the search (it falls back to BM25).
//   - Bounded: the size preset's EmbedPerBuild embeddings per build (contextpool/sizes.go), batches of poolEmbedBatch, 3,000 bytes of
//     a chunk per input, the preset's MaxVecChunks vectors per project, the build's wall-time limit (CWE-400).
//   - Chunk text is untrusted data sent only to an embedding model, which has no tools; logs
//     hold counts only (CWE-532, AU-3).
//
// Dependencies: internal/contextpool and the standard library.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/contextpool"
)

const (
	poolEmbedBatch      = 16
	poolEmbedChunkBytes = 3000
)

// poolEmbedOpts is a build's embeddings request.
type poolEmbedOpts struct {
	key   *APIKey
	need  Trust
	model string
}

// poolEmbedOptions validates the request: an embedding model (from the body or
// GATEWAY_CONTEXT_POOL_EMBED_MODEL) the key may use, and the trust level the build runs at.
func (g *Gateway) poolEmbedOptions(r *http.Request, k *APIKey, body Map) (*poolEmbedOpts, *apiErr) {
	model := g.Cfg.ContextPoolEmbedModel
	if v, present := body["embed_model"]; present {
		s, isStr := v.(string)
		if !isStr || len(s) > 128 || !modelNameRe.MatchString(s) {
			return nil, newErr(400, "embed_model must be a model name", "invalid_request")
		}
		model = s
	}
	if model == "" {
		return nil, newErr(400, "embeddings need a model: name one as embed_model or set GATEWAY_CONTEXT_POOL_EMBED_MODEL", "model_required")
	}
	if !k.MayUse(model) {
		return nil, errModelNotFound()
	}
	need, e := g.requiredTrust(r, k)
	if e != nil {
		return nil, e
	}
	return &poolEmbedOpts{key: k, need: need, model: model}, nil
}

// embedInputs embeds inputs with model for key at trust level need.
//
// SECURITY: the key's allow-list, the operator catalog, the key's slots and token metering apply
// as for POST /v1/embeddings; nodes below the level are never used (embedNodes).
func (g *Gateway) embedInputs(ctx context.Context, key *APIKey, need Trust, model string, inputs []string) ([][]float64, *apiErr) {
	if !key.MayUse(model) {
		return nil, errModelNotFound()
	}
	if _, listed := g.Reg.catalog.PinnedDigest(model); !listed {
		return nil, errModelNotFound()
	}
	licCanon := &Canon{Model: model}
	if key != nil && key.Licence != nil {
		rReq, rAcc, forbidNC, conflictEmpty, active := toReqAcc(policyFromKeyCeiling(key.Licence))
		if active {
			licCanon.Licence = rReq
			licCanon.LicenceAccepted = rAcc
			licCanon.LicenceForbidNC = forbidNC
			licCanon.LicenceConflictEmpty = conflictEmpty
		}
	}
	if le := g.checkModelLicence(licCanon, model); le != nil {
		return nil, le
	}
	var release func()
	if e := g.agentRetry(ctx, func() *apiErr {
		var e *apiErr
		release, e = g.acquireSlots(key, false)
		return e
	}, "overloaded", "concurrency_limit"); e != nil {
		return nil, e
	}
	defer release()
	nodes, e := g.embedNodes(model, need)
	if e != nil {
		return nil, e
	}
	vecs, pt, e := g.callEmbed(ctx, nodes, Map{"model": model, "input": inputs}, len(inputs))
	if e != nil {
		return nil, e
	}
	if pt <= 0 {
		for _, s := range inputs {
			pt += EstimateTokens(s)
		}
	}
	g.Keys.RecordModel(key.ID, model, pt, 0)
	return vecs, nil
}

// embedPool embeds the chunks that have no vector yet and saves the vector file.
func (g *Gateway) embedPool(ctx context.Context, pr *Project, ixf *contextpool.IndexFile, o *poolEmbedOpts, progress func(done, total int)) error {
	st := g.pool.st
	z := st.Sizes()
	vf, err := st.LoadVectors(pr.ID)
	// A different model or trust level starts again: vectors of two models cannot be compared,
	// and vectors made at a lower level must not serve a caller that needs a higher one.
	if err != nil || vf.Model != o.model || vf.Trust != o.need.String() {
		vf = &contextpool.VecFile{Model: o.model, Entries: map[string]string{}}
	}
	if vf.Entries == nil {
		vf.Entries = map[string]string{}
	}
	keep := map[string]bool{}
	paths := make([]string, 0, len(ixf.Files))
	for p, f := range ixf.Files {
		if f.State == contextpool.StateIndexed {
			paths = append(paths, p)
			keep[f.SHA256] = true
		}
	}
	sort.Strings(paths)
	vf.Prune(keep)
	type item struct{ key, text string }
	var batch []item
	embedded, failed := 0, 0
	save := func() error {
		if len(vf.Entries) == 0 || vf.Dims <= 0 {
			return nil
		}
		vf.Trust, vf.At = o.need.String(), time.Now().Unix()
		return st.SaveVectors(pr.ID, vf)
	}
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		in := make([]string, len(batch))
		for i, it := range batch {
			in[i] = it.text
		}
		vecs, e := g.embedInputs(ctx, o.key, o.need, o.model, in)
		cur := batch
		batch = batch[:0]
		if e != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed += len(cur)
			return nil
		}
		for i, v := range vecs {
			if vf.Dims == 0 {
				vf.Dims = len(v)
			}
			enc, ok := contextpool.EncodeVec(v)
			if !ok || len(v) != vf.Dims {
				failed++
				continue
			}
			vf.Entries[cur[i].key] = enc
			embedded++
		}
		return nil
	}
	for i, p := range paths {
		if err := ctx.Err(); err != nil {
			_ = save() // the build ends with err already; what was embedded is kept when it can be
			return err
		}
		progress(i, len(paths))
		f := ixf.Files[p]
		meta, err := st.GetMeta(pr.ID, f.SHA256)
		if err != nil {
			continue
		}
		var blob []byte
		for _, c := range meta.Chunks {
			k := contextpool.VecKey(f.SHA256, c.N)
			if _, have := vf.Entries[k]; have {
				continue
			}
			// SECURITY: per-build and per-project caps from the size preset (CWE-400).
			if embedded+len(batch) >= z.EmbedPerBuild || len(vf.Entries)+len(batch) >= z.MaxVecChunks {
				break
			}
			if blob == nil {
				if blob = g.poolBlob(pr, p, f.SHA256); blob == nil {
					break
				}
			}
			if c.Off < 0 || c.Len <= 0 || c.Off+c.Len > len(blob) {
				continue
			}
			text, _ := capUTF8(poolClean(string(blob[c.Off:c.Off+c.Len])), poolEmbedChunkBytes)
			batch = append(batch, item{k, "File: " + p + "\n" + text})
			if len(batch) >= poolEmbedBatch {
				if err := flush(); err != nil {
					_ = save()
					return err
				}
			}
		}
	}
	if err := flush(); err != nil {
		_ = save()
		return err
	}
	// Paid work that did not reach the disk is a failed build, not a completed one without vectors.
	if err := save(); err != nil {
		log.Printf("context pool: the vectors of project %s could not be saved", pr.ID)
		return errors.New("vectors not saved")
	}
	log.Printf("context pool: key %s embedded %d chunk(s) of project %s (%d failed, %d vectors in all)", o.key.ID, embedded, pr.ID, failed, len(vf.Entries))
	if embedded == 0 && failed > 0 && len(vf.Entries) == 0 {
		return errors.New("embeddings failed")
	}
	return nil
}

// poolDenseHits ranks chunks by similarity to the query, or returns nil when dense search does
// not apply to this caller (no vectors, level not met, model not allowed, embedding failed).
func (g *Gateway) poolDenseHits(ctx context.Context, key *APIKey, need Trust, c *poolCached, query string, max int, prefix string) []contextpool.Hit {
	if c.dense.Chunks() == 0 || key == nil {
		return nil
	}
	if t, known := ParseTrust(c.dense.Trust); !known || !t.Meets(need) {
		return nil
	}
	vecs, e := g.embedInputs(ctx, key, need, c.dense.Model, []string{query})
	if e != nil || len(vecs) != 1 {
		return nil
	}
	return c.ix.SearchDense(c.dense, vecs[0], max, prefix)
}

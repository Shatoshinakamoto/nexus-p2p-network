// =============================================================================
// File: internal/benchprov/swarmpkg.go
// Purpose: lets `p2pbench swarm-work` take jobs that name a package of the community catalog (NBS-35/36). A hub lists
//
//	models as packages, so a job that a gateway offers to the peer network names the content id of the package's signed
//	manifest, not that of a weights file. This file finds out whether such a package holds exactly the weights file
//	that this provider has. Then a score of the file is a score of the package.
//
// Inputs / trust boundaries: model ids from jobs of UNTRUSTED peers; signed manifests from this machine's own
//
//	nexus-runtime, which got them from hubs and peers, so they are untrusted until hash and signature are checked here.
//
// Outputs: which ids stand for this provider's model, and who published them.
// Security controls:
//   - CWE-345 / CWE-347: a manifest must hash to the id that the job names and carry its publisher's signature. The
//     weights are compared by content id, never by name.
//   - CWE-636: fail closed. A package with a second model, an adapter, a large file of unknown kind or a format whose
//     tokenizer and settings are in other files is not "the same model", and an unknown id is another model.
//   - CWE-400 / CWE-770: look-ups per pass are capped and go in random order, and an id that the runtime does not know
//     is asked for again only after an hour or after a new look at the hub, which happens at most every ten minutes. So
//     made-up ids neither hold up a pass nor hide real packages for good, and cost the hub next to nothing.
//   - Nothing of a package is downloaded, opened or run here.
//
// Dependencies: benchnet (the runtime's manifest route), sharepkg (manifest rules); standard library otherwise.
// =============================================================================
package benchprov

import (
	"context"
	"maps"
	"path"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	swarmLookUps   = 500              // packages looked up per pass
	swarmLookAgain = time.Hour        // before the runtime is asked again for a package it did not have
	swarmHubEvery  = 10 * time.Minute // between two looks of the runtime at its hub
	swarmHubTime   = time.Minute      // what such a look may take: until then the runtime is asked in every pass
	swarmSmallFile = 64 << 20         // a file with an unknown ending may be a readme, a template or a picture, but no weights
)

// swarmWhole are the endings of files that hold a whole model: weights, tokenizer and settings. A .safetensors file
// needs other files for that, so a package around it can behave differently from this provider's copy.
var swarmWhole = map[string]bool{".gguf": true, ".nxm": true, ".dbrt": true, ".nexus": true}

// swarmWeights are other endings of files that hold weights.
var swarmWeights = map[string]bool{".safetensors": true, ".bin": true, ".pt": true, ".pth": true, ".ckpt": true, ".pkl": true,
	".onnx": true, ".h5": true, ".msgpack": true, ".npz": true, ".npy": true, ".tflite": true, ".nxu": true, ".ggml": true,
	".mlmodel": true, ".pb": true}

// swarmPackage is what is known about an id that a job names as its model.
type swarmPackage struct {
	ours      bool   // the package holds this provider's model file and no other weights
	publisher string // lowercase hex; empty while the runtime does not have a valid manifest
	asked     time.Time
}

// packageOf reads a signed manifest. raw is nil when the runtime does not have it; model is the content id of this
// provider's model file.
//
// Security: false for every package that could give other answers than the file alone (CWE-636).
func packageOf(raw []byte, model string, pol sharepkg.Policy, now time.Time) *swarmPackage {
	k := &swarmPackage{asked: now}
	l, files, err := sharepkg.VerifyManifestFiles(raw, pol)
	if err != nil {
		return k
	}
	k.publisher = l.Publisher
	whole, same := 0, false
	for _, f := range files {
		switch ext := strings.ToLower(path.Ext(f.Path)); {
		case swarmWhole[ext]:
			whole++
			same = f.CID == model
		case swarmWeights[ext] || f.Bytes > swarmSmallFile:
			return k
		}
	}
	k.ours = l.Kind == "model" && whole == 1 && same
	return k
}

// runs says whether id stands for this provider's model: the content id of the file itself or of a package around it.
func (n *swarmNet) runs(id string) bool {
	k := n.packages[id]
	return id == n.model || (k != nil && k.ours)
}

// publisher returns who published the package id (a key in lowercase hex), or "" for anything else.
func (n *swarmNet) publisher(id string) string {
	if k := n.packages[id]; k != nil {
		return k.publisher
	}
	return ""
}

// lookUp asks the runtime for the packages that jobs for these benchmarks name. found means that at least one of them
// turned out to be this provider's model, so records about it were left out until now. When the runtime does not know a
// package, it is told to look for new listings at its hub, and one of the next passes finds the package.
//
// Security: at most swarmLookUps calls. Go walks a map in random order, so nobody can put their ids in front (CWE-400).
func (n *swarmNet) lookUp(ctx context.Context, r benchnet.Reader, suites []string, now time.Time) (found bool, err error) {
	wanted := map[string]bool{}
	for _, j := range n.Jobs.Recs {
		if j != nil && j.ModelCID != n.model && containsStr(suites, j.Benchmark) {
			wanted[j.ModelCID] = true
		}
	}
	maps.DeleteFunc(n.packages, func(id string, _ *swarmPackage) bool { return !wanted[id] })
	left, unknown := swarmLookUps, false
	for id := range wanted {
		k := n.packages[id]
		// A signed manifest never changes: another one has another id.
		if k == nil || (k.publisher == "" && (now.Sub(k.asked) >= swarmLookAgain || k.asked.Before(n.listedBy))) {
			if left == 0 {
				continue
			}
			left--
			raw, err := r.Client.Manifest(ctx, id)
			if err != nil {
				return found, err
			}
			if n.packages == nil {
				n.packages = map[string]*swarmPackage{}
			}
			k = packageOf(raw, n.model, r.Policy, now)
			n.packages[id] = k
			found = found || k.ours
		}
		unknown = unknown || k.publisher == ""
	}
	if unknown && now.Sub(n.askedHub) >= swarmHubEvery {
		n.askedHub = now
		// A runtime without a hub is no error: then listings come to it in another way.
		if on, _ := r.Client.SyncHub(ctx); on {
			n.listedBy = now.Add(swarmHubTime)
		}
	}
	return found, nil
}

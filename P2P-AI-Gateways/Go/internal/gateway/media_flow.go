// media_flow.go -- media tool jobs, kind "flow" (docs/features/media-jobs.md, "Tool jobs"; DSV-50, DSV-54..56).
//
// Purpose: a person runs NEXUS's sound, speech and picture tools (nexus-engine
// crates/nexus-runtime/src/media_flow.rs, format nexus-media-flow-v1) on their own files using a provider's computer.
// The gateway checks the flow and reads the named files from the person's own uploads and artifacts, sends both in
// one signed media_job, checks every result's signed mark and stores it as the person's artifact.
//
// Inputs / trust boundaries: the flow and file ids come from the client (UNTRUSTED); results come from a node
// (UNTRUSTED). Outputs: artifacts of the key.
//
// Security controls:
//   - CWE-20: fixed format, at most 32 steps and 8 inputs, tool ids from a fixed list; the node's runtime checks
//     every setting again.
//   - OWASP API1 / CWE-639: input ids are read only for the calling key; another key's id is "not found".
//   - The child-safety rule reads every text in the flow (spoken lines, names), as for prompts.
//   - CWE-400 / CWE-770: at most 16 MiB of input and of results per job, 128 MiB of input held for all jobs, one
//     tool job per node at a time, 15 minute wall time.
//   - CWE-345 / CWE-434: sound and picture results need a valid AI or edit mark of the node's key and their digest;
//     text results must be UTF-8 (or JSON) and are stored as text files.
//
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	mediaFlowFormat     = "nexus-media-flow-v1"
	mediaFlowTimeout    = 15 * time.Minute
	mediaFlowMaxSteps   = 32
	mediaFlowMaxInputs  = 8
	mediaFlowMaxBytes   = 16 << 20 // files of one job, in or out (decoded)
	mediaFlowHeldBytes  = 128 << 20
	mediaFlowBodyMax    = 512 << 10
	mediaFlowMaxResults = 32
)

var (
	// mediaFlowTools are the tools this gateway lets through (deny by default: a new engine tool needs a line here).
	mediaFlowTools = []string{"sound.clean", "sound.level", "sound.speed", "sound.mix", "speech.words", "speech.edit",
		"speech.captions", "speech.clips", "speech.cutlist", "speech.say", "speech.dub", "picture.enlarge",
		"picture.cutout", "picture.erase"}
	mediaFlowNameRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// mediaFlowReq is the checked "flow" part of a job request.
type mediaFlowReq struct {
	Flow   Map
	Inputs map[string]string // input name -> attachment id of this key
	Tools  []string          // the tools the flow needs, sorted, once each
	Text   string            // every text in the flow, for the safety rule
}

// parseMediaFlow checks the shape of a flow and of its input map.
//
// SECURITY: this is the gateway's own narrow check; the node's runtime checks the whole flow again (CWE-20).
func parseMediaFlow(flow, inputs any) (*mediaFlowReq, string) {
	f, isMap := flow.(map[string]any)
	if !isMap {
		return nil, "flow must be an object"
	}
	for k := range f {
		if !slices.Contains([]string{"format", "name", "inputs", "steps", "outputs"}, k) {
			return nil, "flow has an unknown field"
		}
	}
	if f["format"] != mediaFlowFormat {
		return nil, "flow.format must be " + mediaFlowFormat
	}
	declared, _ := f["inputs"].(map[string]any)
	steps, _ := f["steps"].([]any)
	outs, _ := f["outputs"].([]any)
	if len(steps) == 0 || len(steps) > mediaFlowMaxSteps || len(declared) > mediaFlowMaxInputs || len(outs) == 0 || len(outs) > mediaFlowMaxSteps {
		return nil, "a flow has 1 to 32 steps, at most 8 inputs and at least one output"
	}
	q := &mediaFlowReq{Flow: f, Inputs: map[string]string{}}
	given, _ := inputs.(map[string]any)
	if len(given) != len(declared) {
		return nil, "inputs needs one file id for each input of the flow"
	}
	for name := range declared {
		id, _ := given[name].(string)
		if !mediaFlowNameRe.MatchString(name) || !attachmentIDPattern.MatchString(id) {
			return nil, "inputs needs one file id for each input of the flow"
		}
		q.Inputs[name] = id
	}
	var text strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			text.WriteString(x)
			text.WriteByte('\n')
		case []any:
			for _, y := range x {
				walk(y)
			}
		case map[string]any:
			for _, y := range x {
				walk(y)
			}
		}
	}
	walk(f["name"])
	for _, s := range steps {
		step, _ := s.(map[string]any)
		tool, _ := step["tool"].(string)
		if !slices.Contains(mediaFlowTools, tool) {
			return nil, "the flow uses a tool this gateway does not know"
		}
		if !slices.Contains(q.Tools, tool) {
			q.Tools = append(q.Tools, tool)
		}
		walk(step["set"])
	}
	slices.Sort(q.Tools)
	q.Text = strings.TrimSpace(text.String())
	return q, ""
}

// mediaFlowSizes adds up the sizes of the key's input files; a wrong or foreign id is an error (CWE-639).
func (g *Gateway) mediaFlowSizes(owner string, q *mediaFlowReq) (int, *apiErr) {
	total := 0
	for _, id := range q.Inputs {
		if g.AttachmentStore == nil {
			return 0, newErr(404, "input file not found", "not_found")
		}
		_, rec, err := g.AttachmentStore.ContentPath(owner, id)
		if err != nil {
			return 0, newErr(404, "input file not found", "not_found")
		}
		if rec.Size > mediaFlowMaxBytes || total > mediaFlowMaxBytes-int(rec.Size) {
			return 0, newErr(413, "the input files are more than 16 MiB together", "media_inputs_too_large")
		}
		total += int(rec.Size)
	}
	return total, nil
}

// mediaFlowCommand reads the input files into the node command. Sizes are checked again on the bytes (CWE-367).
func (g *Gateway) mediaFlowCommand(owner string, q *mediaFlowReq) (Map, bool) {
	in, total := Map{}, 0
	for name, id := range q.Inputs {
		path, _, err := g.AttachmentStore.ContentPath(owner, id)
		if err != nil {
			return nil, false
		}
		data, err := os.ReadFile(path)
		if total += len(data); err != nil || total > mediaFlowMaxBytes {
			return nil, false
		}
		in[name] = base64.StdEncoding.EncodeToString(data)
	}
	return Map{"flow": q.Flow, "inputs": in}, true
}

// mediaFlowResult is one checked result of a tool job.
type mediaFlowResult struct {
	Name, Format string
	Data         []byte
	Mark         Map
}

// checkMediaFlowResult checks a node's answer to a tool job: all results or none.
//
// SECURITY: sizes before decoding, then digest and mark (CWE-400, CWE-345, CWE-434).
func checkMediaFlowResult(res Map, n *Node) ([]mediaFlowResult, string) {
	m, _ := res["media_flow"].(map[string]any)
	list, _ := m["results"].([]any)
	if len(list) == 0 || len(list) > mediaFlowMaxResults {
		return nil, errMediaFormat.Error()
	}
	var out []mediaFlowResult
	total := 0
	for _, x := range list {
		r, _ := x.(map[string]any)
		name, _ := r["name"].(string)
		format, _ := r["format"].(string)
		s, _ := r["data_b64"].(string)
		if !mediaReasonRe.MatchString(name) || s == "" || len(s) > base64.StdEncoding.EncodedLen(mediaFlowMaxBytes) {
			return nil, errMediaFormat.Error()
		}
		data, err := base64.StdEncoding.DecodeString(s)
		if total += len(data); err != nil || total > mediaFlowMaxBytes {
			return nil, errMediaFormat.Error()
		}
		sum := sha256.Sum256(data)
		if d, _ := r["sha256"].(string); d != hex.EncodeToString(sum[:]) {
			return nil, "output_digest_mismatch"
		}
		one := mediaFlowResult{Name: name, Format: format, Data: data}
		switch format {
		case "png", "wav":
			ai, edit, err := checkToolOutput(data, format, n.MediaKey)
			if err != nil {
				return nil, err.Error()
			}
			one.Mark = toolMarkView(ai, edit)
		case "txt":
			if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				return nil, errMediaFormat.Error()
			}
		case "json":
			if !utf8.Valid(data) || !json.Valid(data) {
				return nil, errMediaFormat.Error()
			}
		default:
			return nil, errMediaFormat.Error()
		}
		out = append(out, one)
	}
	return out, ""
}

// toolMarkView is the part of a mark the job owner sees.
func toolMarkView(ai *mediaMark, edit *editMark) Map {
	if ai != nil {
		return markView(ai)
	}
	actions := make([]string, 0, len(edit.Actions))
	for _, a := range edit.Actions {
		actions = append(actions, clipRunes(a, 64))
	}
	return Map{"ai_generated": false, "edited": true, "schema": edit.Schema, "media": clipRunes(edit.Media, 32),
		"actions": actions, "created_utc": clipRunes(edit.CreatedUTC, 40), "key_id": edit.Signature.KeyID, "signature": "valid"}
}

// storeMediaFlow stores checked results as the key's artifacts and returns their job view.
func (g *Gateway) storeMediaFlow(j *mediaJob, results []mediaFlowResult) ([]Map, error) {
	var views []Map
	for i, r := range results {
		rec, err := g.registerArtifact(ArtifactInfo{Owner: j.Owner, JobID: j.ID, TTL: mediaArtifactTTL,
			Filename:  j.ID + "-" + itoa(i+1) + "." + r.Format,
			MediaType: map[string]string{"png": "image/png", "wav": "audio/wav"}[r.Format]}, bytes.NewReader(r.Data))
		if err != nil {
			return nil, err
		}
		v := Map{"name": r.Name, "format": r.Format, "bytes": len(r.Data), "artifact_id": rec.ID,
			"download_url": "/v1/artifacts/" + rec.ID + "/download"}
		if r.Mark != nil {
			v["mark"] = r.Mark
		}
		views = append(views, v)
	}
	return views, nil
}

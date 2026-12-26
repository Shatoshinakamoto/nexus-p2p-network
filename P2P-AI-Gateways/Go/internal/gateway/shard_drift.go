package gateway

// shard_drift.go — PRC-F-37a: deterministic, zero-dependency prompt/response drift scorer
// for sharded stage output (complementing canary and duplicate checks in output_checks.go).
//
// Security controls:
//   - NIST SI-7 / SI-10: detects empty, control-corrupted, repetition-collapsed, or severely
//     off-prompt shard stage answers and records a bounded strike (shardDriftWeight = 5.0).
//   - CWE-400 / CWE-1333: linear-time scanning capped by maxCheckWords and maxDriftScanBytes;
//     no regexes on untrusted model output.
//   - CWE-532: returns fixed allow-listed reason codes only, never logging prompts or answers.
// Dependencies: Go standard library only (reuses words() from output_checks.go).

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	shardDriftWeight     = 5.0
	maxDriftScanBytes    = 64 << 10
	maxControlRatio      = 0.05
	minUniqueWordRatio   = 0.20
	minWordsForCollapse  = 12
	maxSameRuneRun       = 24
	minPromptWordsForRel = 4
)

// Fixed allow-listed reasons (all match repWhyRe).
const (
	ReasonShardEmpty          = "shard_empty"
	ReasonShardControlChars   = "shard_control_chars"
	ReasonShardRepetitionLoop = "shard_repetition_loop"
	ReasonShardLowRelevance   = "shard_low_relevance"
)

// ShardDriftConfig controls optional relevance checking in CheckShardOutputDrift.
type ShardDriftConfig struct {
	// MinPromptOverlap rejects answers sharing less than this fraction of prompt content words
	// when the prompt has at least minPromptWordsForRel words. Zero disables the overlap check.
	MinPromptOverlap float64
}

// ShardDriftResult holds the deterministic drift verdict and bounded numeric diagnostics.
type ShardDriftResult struct {
	OK           bool
	Reason       string
	ControlRatio float64
	UniqueRatio  float64
	Overlap      float64
}

// CheckShardOutputDrift evaluates a sharded stage answer for structural corruption,
// repetition collapse, or severe prompt drift without requiring an external judge model.
func CheckShardOutputDrift(prompt, answer string, cfg ShardDriftConfig) ShardDriftResult {
	trimmed := strings.TrimSpace(answer)
	if trimmed == "" {
		return ShardDriftResult{OK: false, Reason: ReasonShardEmpty}
	}
	scan := trimmed
	if len(scan) > maxDriftScanBytes {
		scan = scan[:maxDriftScanBytes]
	}

	totalRunes := 0
	ctrlRunes := 0
	var prev rune
	runLen := 0
	maxRun := 0
	for len(scan) > 0 {
		r, sz := utf8.DecodeRuneInString(scan)
		scan = scan[sz:]
		totalRunes++
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			ctrlRunes++
		}
		if r == prev && !unicode.IsSpace(r) {
			runLen++
		} else {
			prev = r
			runLen = 1
		}
		if runLen > maxRun {
			maxRun = runLen
		}
	}
	ctrlRatio := 0.0
	if totalRunes > 0 {
		ctrlRatio = float64(ctrlRunes) / float64(totalRunes)
	}
	if ctrlRatio > maxControlRatio {
		return ShardDriftResult{OK: false, Reason: ReasonShardControlChars, ControlRatio: ctrlRatio}
	}
	if maxRun >= maxSameRuneRun {
		return ShardDriftResult{OK: false, Reason: ReasonShardRepetitionLoop, ControlRatio: ctrlRatio}
	}

	// Token collapse / repetition check (linear scan, capped at maxCheckWords).
	fields := strings.Fields(strings.ToLower(trimmed))
	if len(fields) > maxCheckWords {
		fields = fields[:maxCheckWords]
	}
	uniq := make(map[string]struct{}, len(fields))
	for _, w := range fields {
		uniq[w] = struct{}{}
	}
	uniqRatio := 1.0
	if len(fields) > 0 {
		uniqRatio = float64(len(uniq)) / float64(len(fields))
	}
	if len(fields) >= minWordsForCollapse && uniqRatio < minUniqueWordRatio {
		return ShardDriftResult{
			OK:           false,
			Reason:       ReasonShardRepetitionLoop,
			ControlRatio: ctrlRatio,
			UniqueRatio:  uniqRatio,
		}
	}

	overlap := 1.0
	if cfg.MinPromptOverlap > 0 {
		pw := words(prompt)
		if len(pw) >= minPromptWordsForRel {
			aw := words(trimmed)
			hit := 0
			for w := range pw {
				if aw[w] {
					hit++
				}
			}
			overlap = float64(hit) / float64(len(pw))
			if overlap < cfg.MinPromptOverlap {
				return ShardDriftResult{
					OK:           false,
					Reason:       ReasonShardLowRelevance,
					ControlRatio: ctrlRatio,
					UniqueRatio:  uniqRatio,
					Overlap:      overlap,
				}
			}
		}
	}

	return ShardDriftResult{
		OK:           true,
		ControlRatio: ctrlRatio,
		UniqueRatio:  uniqRatio,
		Overlap:      overlap,
	}
}

// RecordShardDrift records a bounded strike on nodeName for a failed CheckShardOutputDrift result.
// Only fixed allow-listed reasons are accepted; unknown reasons are ignored (fail safe, CWE-117).
func RecordShardDrift(r *Registry, nodeName string, res ShardDriftResult) bool {
	if r == nil || res.OK {
		return false
	}
	switch res.Reason {
	case ReasonShardEmpty, ReasonShardControlChars, ReasonShardRepetitionLoop, ReasonShardLowRelevance:
		return r.Strike(nodeName, shardDriftWeight, res.Reason, false)
	default:
		return false
	}
}

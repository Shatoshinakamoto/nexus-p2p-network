// =============================================================================
// File: P2P-AI-Gateways/Go/internal/mapred/mapred.go
// Purpose: Bounded context-sharded map_reduce planner and deterministic apex
//          synthesizer (docs/architecture.md:207, docs/features/long-text.md).
//          Enforces shard size caps, conservative 2-byte/token budgets,
//          content-digest deduplication with citation-alias retention, and
//          exact shard coverage plus citation-ID preservation at synthesis.
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/hex, errors,
//            fmt, math/bits, sort, strings, unicode/utf8)
//   - fails: ErrInvalidConfig, ErrInvalidInput, ErrShardLimitExceeded,
//            ErrTokenBudgetExceeded, ErrMissingCitation, ErrDuplicateShardID
//   - provide: PlanConfig, DefaultPlanConfig, ValidatePlanConfig,
//              EstimateTokens, Chunk, ShardChunk, Shard, Plan, PlanShards,
//              MapNote, Synthesis, Synthesize
//
// Security:
//   - CWE-20 / CWE-190: validates UTF-8 text, closed ASCII citation IDs,
//     overflow-safe byte/token accumulation via math/bits, and strict shard
//     ID matching between plan and map notes.
//   - CWE-400: hard caps on chunk count, raw bytes, shard count, shard bytes,
//     note length, notes per shard, and total/apex token budgets.
//   - OWASP LLM01 / honesty (long-text.md): every planned shard must report a
//     note before synthesis succeeds, workers cannot inject unknown citation
//     IDs, and duplicate chunk bodies retain all alias citations deterministically.
// =============================================================================

package mapred

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// MaxAllowedInputChunks caps raw input chunks per planning call (CWE-400).
	MaxAllowedInputChunks = 4096
	// MaxAllowedTotalBytes caps total raw input bytes per planning call (4 MiB, CWE-400).
	MaxAllowedTotalBytes = 4 * 1024 * 1024
	// MaxAllowedShards caps the number of shards emitted per request (CWE-400).
	MaxAllowedShards = 256
	// MaxAllowedShardBytes caps bytes placed in any single shard (64 KiB, CWE-400).
	MaxAllowedShardBytes = 64 * 1024
	// MaxAllowedTokenBudget caps per-plan or apex synthesis token budgets (CWE-400).
	MaxAllowedTokenBudget = 1_000_000
	// MaxAllowedCitationIDLen caps citation identifier byte length (CWE-20).
	MaxAllowedCitationIDLen = 64
	// MaxAllowedNotesPerShard caps distinct chunks packed into one shard (CWE-400).
	MaxAllowedNotesPerShard = 128
	// MinShardBytes keeps shard sizes large enough to make boundary splitting viable.
	MinShardBytes = 64
	// MinShardTokens matches the conservative 2-byte/token estimate of MinShardBytes.
	MinShardTokens = 32
)

var (
	// ErrInvalidConfig is returned when PlanConfig limits are out of range.
	ErrInvalidConfig = errors.New("mapred: invalid config")
	// ErrInvalidInput is returned for malformed chunks, citation IDs, or notes.
	ErrInvalidInput = errors.New("mapred: invalid input")
	// ErrShardLimitExceeded is returned when packing requires more than MaxShards.
	ErrShardLimitExceeded = errors.New("mapred: shard limit exceeded")
	// ErrTokenBudgetExceeded is returned when token usage exceeds the configured budget.
	ErrTokenBudgetExceeded = errors.New("mapred: token budget exceeded")
	// ErrMissingCitation is returned when a non-empty note omits citations or cites unknown IDs.
	ErrMissingCitation = errors.New("mapred: invalid or missing citation id")
	// ErrDuplicateShardID is returned when a plan or note list contains duplicate shard IDs.
	ErrDuplicateShardID = errors.New("mapred: duplicate shard id")
)

// PlanConfig bounds sharding and token allocation for one map_reduce job.
type PlanConfig struct {
	MaxShards        int
	MaxShardBytes    int
	MaxShardTokens   int
	TotalTokenBudget int
	Deduplicate      bool
}

// DefaultPlanConfig returns safe defaults aligned with docs/features/long-text.md.
func DefaultPlanConfig() PlanConfig {
	return PlanConfig{
		MaxShards:        32,
		MaxShardBytes:    12 * 1024,
		MaxShardTokens:   6 * 1024,
		TotalTokenBudget: 96 * 1024,
		Deduplicate:      true,
	}
}

// Chunk represents one source text segment anchored to a caller-supplied citation ID.
type Chunk struct {
	CitationID string
	Text       string
}

// ShardChunk is one bounded, deduplicated chunk placed inside a shard.
type ShardChunk struct {
	CitationID      string
	AliasCitations  []string
	Part            int
	TotalParts      int
	Digest          string
	Text            string
	EstimatedTokens int
}

// Shard groups bounded chunks assigned to a single map worker call.
type Shard struct {
	ID              string
	Index           int
	Chunks          []ShardChunk
	Bytes           int
	EstimatedTokens int
	Citations       []string
}

// Plan holds the deterministic shard layout and accounting totals.
type Plan struct {
	Shards               []Shard
	UniqueChunks         int
	DeduplicatedChunks   int
	TotalBytes           int
	TotalEstimatedTokens int
	AllCitations         []string
}

// MapNote carries one map worker's extracted note for a single planned shard.
type MapNote struct {
	ShardID     string
	CitationIDs []string
	Summary     string
	Empty       bool
	Truncated   bool
}

// Synthesis holds the deterministic apex-merged answer context and citation audit.
type Synthesis struct {
	Text               string
	CitedIDs           []string
	MissingCitationIDs []string
	NotesUsed          int
	NotesEmpty         int
	TruncatedNotes     int
	EstimatedTokens    int
	Digest             string
}

// ValidatePlanConfig validates all bounds before sharding begins.
// Security: enforces closed positive ranges capped at package-wide ceilings (CWE-20, CWE-400).
func ValidatePlanConfig(cfg PlanConfig) error {
	if cfg.MaxShards < 1 || cfg.MaxShards > MaxAllowedShards {
		return fmt.Errorf("%w: MaxShards=%d out of [1,%d]", ErrInvalidConfig, cfg.MaxShards, MaxAllowedShards)
	}
	if cfg.MaxShardBytes < MinShardBytes || cfg.MaxShardBytes > MaxAllowedShardBytes {
		return fmt.Errorf("%w: MaxShardBytes=%d out of [%d,%d]", ErrInvalidConfig, cfg.MaxShardBytes, MinShardBytes, MaxAllowedShardBytes)
	}
	if cfg.MaxShardTokens < MinShardTokens || cfg.MaxShardTokens > MaxAllowedTokenBudget {
		return fmt.Errorf("%w: MaxShardTokens=%d out of [%d,%d]", ErrInvalidConfig, cfg.MaxShardTokens, MinShardTokens, MaxAllowedTokenBudget)
	}
	if cfg.TotalTokenBudget < cfg.MaxShardTokens || cfg.TotalTokenBudget > MaxAllowedTokenBudget {
		return fmt.Errorf("%w: TotalTokenBudget=%d out of [%d,%d]", ErrInvalidConfig, cfg.TotalTokenBudget, cfg.MaxShardTokens, MaxAllowedTokenBudget)
	}
	return nil
}

// EstimateTokens computes a conservative 2-byte-per-token ceiling matching
// docs/features/long-text.md so prompts are not silently truncated by workers.
func EstimateTokens(text string) int {
	n := len(text)
	if n == 0 {
		return 0
	}
	return (n + 1) / 2
}

// validCitationID enforces non-empty ASCII [A-Za-z0-9._:/-] within MaxAllowedCitationIDLen.
// SECURITY: blocks control chars, whitespace, and delimiter injection (CWE-20, CWE-117).
func validCitationID(id string) bool {
	if len(id) == 0 || len(id) > MaxAllowedCitationIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		isSafePunct := b == '.' || b == '_' || b == ':' || b == '/' || b == '-'
		if !isAlphaNum && !isSafePunct {
			return false
		}
	}
	return true
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func safeAddUint64(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, false
	}
	return sum, true
}

// splitUTF8Safe divides text into chunks each <= maxBytes without breaking UTF-8 runes.
// Prefers paragraph breaks, then newlines, then ASCII spaces before hard rune boundaries.
func splitUTF8Safe(text string, maxBytes int) []string {
	if len(text) <= maxBytes {
		return []string{text}
	}
	var parts []string
	rem := text
	for len(rem) > maxBytes {
		cut := maxBytes
		// Prefer paragraph, newline, then space within the second half of the slice.
		window := rem[:cut]
		minSplit := maxBytes / 2
		if idx := strings.LastIndex(window, "\n\n"); idx >= minSplit {
			cut = idx + 2
		} else if idx := strings.LastIndexByte(window, '\n'); idx >= minSplit {
			cut = idx + 1
		} else if idx := strings.LastIndexByte(window, ' '); idx >= minSplit {
			cut = idx + 1
		} else {
			// Back up while sitting inside a UTF-8 continuation byte.
			for cut > 0 && !utf8.RuneStart(rem[cut]) {
				cut--
			}
			if cut == 0 {
				_, size := utf8.DecodeRuneInString(rem)
				cut = size
			}
		}
		piece := strings.TrimSpace(rem[:cut])
		if piece != "" {
			parts = append(parts, piece)
		}
		rem = strings.TrimSpace(rem[cut:])
	}
	if rem != "" {
		parts = append(parts, rem)
	}
	return parts
}

func sortedUnique(in map[string]struct{}) []string {
	out := make([]string, 0, len(in))
	for k := range in {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PlanShards validates chunks, deduplicates identical chunk content while retaining
// alias citations, splits oversized chunks safely, and packs shards under strict
// byte, shard-count, and token-budget ceilings.
//
// Security: fails closed on invalid UTF-8, bad citation IDs, overflow, oversized
// inputs, shard-count overflow, or token-budget exhaustion (CWE-20, CWE-190, CWE-400).
func PlanShards(cfg PlanConfig, chunks []Chunk) (Plan, error) {
	if err := ValidatePlanConfig(cfg); err != nil {
		return Plan{}, err
	}
	if len(chunks) == 0 || len(chunks) > MaxAllowedInputChunks {
		return Plan{}, fmt.Errorf("%w: chunk count=%d out of [1,%d]", ErrInvalidInput, len(chunks), MaxAllowedInputChunks)
	}

	// Effective per-chunk byte limit respects both MaxShardBytes and MaxShardTokens (2 bytes/token).
	effectiveMaxBytes := cfg.MaxShardBytes
	if tokenByteCap := cfg.MaxShardTokens * 2; tokenByteCap < effectiveMaxBytes {
		effectiveMaxBytes = tokenByteCap
	}
	if effectiveMaxBytes < 1 {
		return Plan{}, fmt.Errorf("%w: effective shard byte limit is 0", ErrInvalidConfig)
	}

	var totalRawBytes uint64
	allCitationsSet := make(map[string]struct{}, len(chunks))

	type dedupEntry struct {
		canonical string
		aliases   map[string]struct{}
		digest    string
		text      string
	}
	var entries []*dedupEntry
	byDigest := make(map[string]*dedupEntry, len(chunks))
	dedupCount := 0

	for i, ch := range chunks {
		if !validCitationID(ch.CitationID) {
			return Plan{}, fmt.Errorf("%w: chunk %d has invalid citation id", ErrInvalidInput, i)
		}
		if !utf8.ValidString(ch.Text) {
			return Plan{}, fmt.Errorf("%w: chunk %d contains invalid UTF-8", ErrInvalidInput, i)
		}
		trimmed := strings.TrimSpace(ch.Text)
		if trimmed == "" {
			return Plan{}, fmt.Errorf("%w: chunk %d has empty text", ErrInvalidInput, i)
		}
		var ok bool
		totalRawBytes, ok = safeAddUint64(totalRawBytes, uint64(len(trimmed)))
		if !ok || totalRawBytes > MaxAllowedTotalBytes {
			return Plan{}, fmt.Errorf("%w: total input bytes exceed %d", ErrInvalidInput, MaxAllowedTotalBytes)
		}
		allCitationsSet[ch.CitationID] = struct{}{}

		digest := sha256Hex(trimmed)
		if cfg.Deduplicate {
			if existing, found := byDigest[digest]; found {
				dedupCount++
				if ch.CitationID != existing.canonical {
					existing.aliases[ch.CitationID] = struct{}{}
				}
				continue
			}
		}
		entry := &dedupEntry{
			canonical: ch.CitationID,
			aliases:   make(map[string]struct{}),
			digest:    digest,
			text:      trimmed,
		}
		entries = append(entries, entry)
		if cfg.Deduplicate {
			byDigest[digest] = entry
		}
	}

	// Expand entries into bounded ShardChunks before greedy packing.
	var items []ShardChunk
	for _, e := range entries {
		aliases := sortedUnique(e.aliases)
		parts := splitUTF8Safe(e.text, effectiveMaxBytes)
		for idx, p := range parts {
			tok := EstimateTokens(p)
			if len(p) > cfg.MaxShardBytes || tok > cfg.MaxShardTokens {
				return Plan{}, fmt.Errorf("%w: chunk part exceeds shard caps", ErrInvalidInput)
			}
			var aliasCopy []string
			if len(aliases) > 0 {
				aliasCopy = make([]string, len(aliases))
				copy(aliasCopy, aliases)
			}
			items = append(items, ShardChunk{
				CitationID:      e.canonical,
				AliasCitations:  aliasCopy,
				Part:            idx + 1,
				TotalParts:      len(parts),
				Digest:          sha256Hex(p),
				Text:            p,
				EstimatedTokens: tok,
			})
		}
	}

	var shards []Shard
	var current Shard
	currentCiteSet := make(map[string]struct{})
	var totalBytes uint64
	var totalTokens uint64

	flush := func() error {
		if len(current.Chunks) == 0 {
			return nil
		}
		if len(shards) >= cfg.MaxShards {
			return fmt.Errorf("%w: need more than %d shards", ErrShardLimitExceeded, cfg.MaxShards)
		}
		current.Index = len(shards)
		current.ID = fmt.Sprintf("shard-%04d", current.Index+1)
		current.Citations = sortedUnique(currentCiteSet)
		shards = append(shards, current)
		current = Shard{}
		currentCiteSet = make(map[string]struct{})
		return nil
	}

	for _, it := range items {
		itemBytes := len(it.Text)
		fitsBytes := current.Bytes+itemBytes <= cfg.MaxShardBytes
		fitsTokens := current.EstimatedTokens+it.EstimatedTokens <= cfg.MaxShardTokens
		fitsCount := len(current.Chunks) < MaxAllowedNotesPerShard
		if len(current.Chunks) > 0 && (!fitsBytes || !fitsTokens || !fitsCount) {
			if err := flush(); err != nil {
				return Plan{}, err
			}
		}
		current.Chunks = append(current.Chunks, it)
		current.Bytes += itemBytes
		current.EstimatedTokens += it.EstimatedTokens
		currentCiteSet[it.CitationID] = struct{}{}
		for _, a := range it.AliasCitations {
			currentCiteSet[a] = struct{}{}
		}
		var ok bool
		totalBytes, ok = safeAddUint64(totalBytes, uint64(itemBytes))
		if !ok || totalBytes > MaxAllowedTotalBytes {
			return Plan{}, fmt.Errorf("%w: sharded byte total exceeds %d", ErrInvalidInput, MaxAllowedTotalBytes)
		}
		totalTokens, ok = safeAddUint64(totalTokens, uint64(it.EstimatedTokens))
		if !ok || totalTokens > uint64(cfg.TotalTokenBudget) {
			return Plan{}, fmt.Errorf("%w: estimated %d exceeds budget %d", ErrTokenBudgetExceeded, totalTokens, cfg.TotalTokenBudget)
		}
	}
	if err := flush(); err != nil {
		return Plan{}, err
	}

	return Plan{
		Shards:               shards,
		UniqueChunks:         len(entries),
		DeduplicatedChunks:   dedupCount,
		TotalBytes:           int(totalBytes),
		TotalEstimatedTokens: int(totalTokens),
		AllCitations:         sortedUnique(allCitationsSet),
	}, nil
}

// Synthesize deterministically merges map worker notes according to plan order,
// verifies exact shard coverage (no missing, duplicate, or unknown shards),
// enforces citation-ID validity against each shard's allowed citations, and checks
// apexTokenBudget before returning the synthesis.
//
// Security:
//   - Prevents fabricated citation IDs from untrusted worker replies (CWE-20).
//   - Refuses partial synthesis so omitted shards cannot look complete.
//   - Enforces apexTokenBudget and per-note size caps (CWE-400).
func Synthesize(plan Plan, notes []MapNote, apexTokenBudget int) (Synthesis, error) {
	if len(plan.Shards) == 0 || len(plan.Shards) > MaxAllowedShards {
		return Synthesis{}, fmt.Errorf("%w: invalid plan shard count %d", ErrInvalidInput, len(plan.Shards))
	}
	if apexTokenBudget < 1 || apexTokenBudget > MaxAllowedTokenBudget {
		return Synthesis{}, fmt.Errorf("%w: apexTokenBudget=%d out of [1,%d]", ErrInvalidConfig, apexTokenBudget, MaxAllowedTokenBudget)
	}

	planIndex := make(map[string]map[string]struct{}, len(plan.Shards))
	allPlanCitations := make(map[string]struct{}, len(plan.AllCitations))
	for _, cid := range plan.AllCitations {
		if !validCitationID(cid) {
			return Synthesis{}, fmt.Errorf("%w: plan contains invalid citation id", ErrMissingCitation)
		}
		allPlanCitations[cid] = struct{}{}
	}
	for _, sh := range plan.Shards {
		if sh.ID == "" {
			return Synthesis{}, fmt.Errorf("%w: plan contains empty shard id", ErrInvalidInput)
		}
		if _, exists := planIndex[sh.ID]; exists {
			return Synthesis{}, fmt.Errorf("%w: %q", ErrDuplicateShardID, sh.ID)
		}
		allowed := make(map[string]struct{}, len(sh.Citations))
		for _, cid := range sh.Citations {
			if !validCitationID(cid) {
				return Synthesis{}, fmt.Errorf("%w: shard %q has invalid citation id", ErrMissingCitation, sh.ID)
			}
			allowed[cid] = struct{}{}
			allPlanCitations[cid] = struct{}{}
		}
		planIndex[sh.ID] = allowed
	}

	noteByShard := make(map[string]MapNote, len(notes))
	for _, n := range notes {
		allowedCites, known := planIndex[n.ShardID]
		if !known {
			return Synthesis{}, fmt.Errorf("%w: unknown shard id %q", ErrInvalidInput, n.ShardID)
		}
		if _, dup := noteByShard[n.ShardID]; dup {
			return Synthesis{}, fmt.Errorf("%w: %q", ErrDuplicateShardID, n.ShardID)
		}
		if !utf8.ValidString(n.Summary) {
			return Synthesis{}, fmt.Errorf("%w: shard %q summary has invalid UTF-8", ErrInvalidInput, n.ShardID)
		}
		if len(n.Summary) > MaxAllowedShardBytes {
			return Synthesis{}, fmt.Errorf("%w: shard %q summary exceeds %d bytes", ErrInvalidInput, n.ShardID, MaxAllowedShardBytes)
		}
		trimmed := strings.TrimSpace(n.Summary)
		if !n.Empty {
			if trimmed == "" {
				return Synthesis{}, fmt.Errorf("%w: non-empty note for shard %q has blank summary", ErrInvalidInput, n.ShardID)
			}
			if len(n.CitationIDs) == 0 {
				return Synthesis{}, fmt.Errorf("%w: shard %q non-empty note must carry citations", ErrMissingCitation, n.ShardID)
			}
		}
		// SECURITY: every citation claimed by a worker must belong to that exact shard.
		for _, cid := range n.CitationIDs {
			if !validCitationID(cid) {
				return Synthesis{}, fmt.Errorf("%w: shard %q invalid citation %q", ErrMissingCitation, n.ShardID, cid)
			}
			if _, ok := allowedCites[cid]; !ok {
				return Synthesis{}, fmt.Errorf("%w: shard %q cannot cite %q", ErrMissingCitation, n.ShardID, cid)
			}
		}
		noteByShard[n.ShardID] = n
	}

	if len(noteByShard) != len(plan.Shards) {
		return Synthesis{}, fmt.Errorf("%w: received notes for %d of %d shards", ErrInvalidInput, len(noteByShard), len(plan.Shards))
	}

	citedSet := make(map[string]struct{})
	var lines []string
	notesUsed := 0
	notesEmpty := 0
	truncated := 0

	// Emit strictly in plan shard order so synthesis is invariant to worker completion order.
	for _, sh := range plan.Shards {
		n := noteByShard[sh.ID]
		if n.Truncated {
			truncated++
		}
		if n.Empty {
			notesEmpty++
			continue
		}
		cset := make(map[string]struct{}, len(n.CitationIDs))
		for _, cid := range n.CitationIDs {
			cset[cid] = struct{}{}
			citedSet[cid] = struct{}{}
		}
		sortedCites := sortedUnique(cset)
		line := fmt.Sprintf("[cite:%s] %s", strings.Join(sortedCites, ","), strings.TrimSpace(n.Summary))
		lines = append(lines, line)
		notesUsed++
	}

	text := strings.Join(lines, "\n")
	estTokens := EstimateTokens(text)
	if estTokens > apexTokenBudget {
		return Synthesis{}, fmt.Errorf("%w: apex synthesis requires %d tokens > budget %d", ErrTokenBudgetExceeded, estTokens, apexTokenBudget)
	}

	missingSet := make(map[string]struct{})
	for cid := range allPlanCitations {
		if _, seen := citedSet[cid]; !seen {
			missingSet[cid] = struct{}{}
		}
	}

	return Synthesis{
		Text:               text,
		CitedIDs:           sortedUnique(citedSet),
		MissingCitationIDs: sortedUnique(missingSet),
		NotesUsed:          notesUsed,
		NotesEmpty:         notesEmpty,
		TruncatedNotes:     truncated,
		EstimatedTokens:    estTokens,
		Digest:             sha256Hex(text),
	}, nil
}

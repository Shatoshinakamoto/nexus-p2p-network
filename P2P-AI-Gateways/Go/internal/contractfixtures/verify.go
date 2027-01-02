// =============================================================================
// File: P2P-AI-Gateways/Go/internal/contractfixtures/verify.go
// Purpose: NXH-OSS-01 single-source cross-language contract verifier covering
//          nexus.wait_state.v1, nexus.physics_telemetry.v1, DualLedger (13
//          chains / 12 exchanges + free-by-default invariants),
//          nexus.approval_nti69.v1 raw-action-first approval envelopes, and
//          PublicAdvertListing validation (delegating role/OS/slots to
//          internal/advertslice and chains to internal/paydual).
//
// Capability contract:
//   - needs: internal/waitboard, internal/physicstelem, internal/paydual,
//            internal/advertslice, Go standard library
//   - fails: ErrInvalidCorpus, ErrCorpusLimitExceeded, ErrDualLedgerInvariant,
//            ErrRawActionMustBeFirst, ErrInvalidSummaryLabel,
//            ErrApprovalExpired, ErrActionDigestMismatch, ErrInvalidApproval,
//            ErrInvalidAdvertListing
//   - provide: ApprovalNTI69SchemaV1, UntrustedSummaryLabel,
//              ApprovalNTI69Envelope, PublicAdvertListing, CorpusReport,
//              VerifyDualLedgerInvariants, VerifyApprovalNTI69Envelope,
//              VerifyApprovalNTI69WithRawHash, VerifyPublicAdvertListing,
//              UnmarshalPublicAdvertListing, VerifyContractCorpusJSON
//
// Security:
//   - CWE-20: DisallowUnknownFields + trailing-token checks on JSON envelopes,
//     strict allow-list validation, and lower-hex SHA-256 checks.
//   - CWE-208: constant-time digest comparison via crypto/subtle.
//   - CWE-400: 256 KiB corpus cap, 16 KiB advert cap, bounded strings/lists.
//   - NTI-69 / OWASP LLM06: raw_action must be displayed first alongside the
//     explicitly labeled untrusted_model_summary, bound to nonce + expiry +
//     SHA-256 digest.
// =============================================================================

package contractfixtures

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/advertslice"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/paydual"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/physicstelem"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/waitboard"
)

const (
	// ApprovalNTI69SchemaV1 is the canonical NTI-69 raw-action-first approval schema.
	ApprovalNTI69SchemaV1 = "nexus.approval_nti69.v1"
	// UntrustedSummaryLabel marks model-authored summaries as untrusted metadata.
	UntrustedSummaryLabel = "untrusted_model_summary"
	// MaxCorpusBytes caps cross-language fixture JSON payloads (CWE-400).
	MaxCorpusBytes = 256 * 1024
	// MaxAdvertBytes caps serialized PublicAdvertListing payloads (CWE-400).
	MaxAdvertBytes = 16 * 1024
	// MaxRawActionBytes bounds raw command strings carried in NTI-69 envelopes.
	MaxRawActionBytes = 8192
	// MaxSummaryBytes bounds model summary text carried in NTI-69 envelopes.
	MaxSummaryBytes = 2048
	// MaxNonceBytes bounds approval nonce length.
	MaxNonceBytes = 128
	// MaxAdvertNameBytes bounds listing display names and regions.
	MaxAdvertNameBytes = 128
	// MaxAdvertTags bounds model tag count on a public listing.
	MaxAdvertTags = 32
	sha256HexLen  = 64
)

var (
	// ErrInvalidCorpus indicates malformed or inconsistent contract fixture data.
	ErrInvalidCorpus = errors.New("contractfixtures: invalid contract corpus")
	// ErrCorpusLimitExceeded indicates a fixture payload exceeded size caps.
	ErrCorpusLimitExceeded = errors.New("contractfixtures: payload limit exceeded")
	// ErrDualLedgerInvariant indicates 13-chain / 12-exchange or default-free drift.
	ErrDualLedgerInvariant = errors.New("contractfixtures: dual ledger invariant failed")
	// ErrRawActionMustBeFirst matches canonical NTI-69 error code.
	ErrRawActionMustBeFirst = errors.New("raw_action_must_be_displayed_first")
	// ErrInvalidSummaryLabel indicates missing or tampered model summary label.
	ErrInvalidSummaryLabel = errors.New("invalid_model_summary_label")
	// ErrApprovalExpired matches canonical NTI-69 error code.
	ErrApprovalExpired = errors.New("approval_expired")
	// ErrActionDigestMismatch matches canonical NTI-69 error code.
	ErrActionDigestMismatch = errors.New("action_digest_mismatch")
	// ErrInvalidApproval indicates invalid raw_action, nonce, or digest format.
	ErrInvalidApproval = errors.New("contractfixtures: invalid approval envelope")
	// ErrInvalidAdvertListing indicates an invalid PublicAdvertListing payload.
	ErrInvalidAdvertListing = errors.New("contractfixtures: invalid public advert listing")
)

var canonicalChains13 = []string{
	"ethereum", "polygon", "arbitrum", "optimism", "base",
	"avalanche", "kite_l1", "bnb_smart_chain", "sui", "solana",
	"zksync_era", "linea", "scroll",
}

var canonicalExchanges12 = []string{
	"coinbase", "binance", "kraken", "okx", "bybit", "kucoin",
	"gate_io", "bitfinex", "htx", "bitget", "mexc", "crypto_com",
}

// ApprovalNTI69Envelope models the raw-action-first approval surface contract (NTI-69).
type ApprovalNTI69Envelope struct {
	Schema            string `json:"schema,omitempty"`
	RawAction         string `json:"raw_action"`
	ModelSummary      string `json:"model_summary"`
	ModelSummaryLabel string `json:"model_summary_label"`
	RawActionFirst    bool   `json:"raw_action_first"`
	ActionSHA256      string `json:"action_sha256"`
	Nonce             string `json:"nonce"`
	ExpiresAtEpochS   int64  `json:"expires_at_epoch_s"`
}

// PublicAdvertListing models a sanitized marketplace/gateway node advert listing.
type PublicAdvertListing struct {
	NodeID           string         `json:"node_id"`
	DisplayName      string         `json:"display_name"`
	Role             string         `json:"role"`
	OS               string         `json:"os"`
	Region           string         `json:"region"`
	OpenSlots        map[string]int `json:"open_slots"`
	ModelTags        []string       `json:"model_tags"`
	FreeTierEnabled  bool           `json:"free_tier_enabled"`
	WalletRequired   bool           `json:"wallet_required"`
	AcceptedChainIDs []string       `json:"accepted_chain_ids"`
}

// CorpusReport summarizes passed checks from VerifyContractCorpusJSON.
type CorpusReport struct {
	WaitStateChecks     int `json:"wait_state_checks"`
	PhysicsChecks       int `json:"physics_checks"`
	ApprovalNTI69Checks int `json:"approval_nti69_checks"`
}

func isLowerHexSHA256(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHex := c >= 'a' && c <= 'f'
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}

func isValidASCIIID(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' && c != '.' && c != ':' {
			return false
		}
	}
	return true
}

func isPrintableBounded(s string, maxLen int) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// VerifyDualLedgerInvariants verifies exact 13-chain / 12-exchange parity and
// default free-without-wallet / auto-pay-off posture against internal/paydual.
func VerifyDualLedgerInvariants() error {
	reg := paydual.DefaultChainRegistry()
	if reg.Count() != 13 {
		return fmt.Errorf("%w: expected 13 chains, got %d", ErrDualLedgerInvariant, reg.Count())
	}
	for _, id := range canonicalChains13 {
		spec, ok := reg.Lookup(id)
		if !ok || !spec.Enabled {
			return fmt.Errorf("%w: missing or disabled canonical chain %q", ErrDualLedgerInvariant, id)
		}
	}

	exchanges := paydual.DefaultExchangeIDs()
	if len(exchanges) != 12 {
		return fmt.Errorf("%w: expected 12 exchanges, got %d", ErrDualLedgerInvariant, len(exchanges))
	}
	exSet := make(map[string]struct{}, len(exchanges))
	for _, ex := range exchanges {
		if _, dup := exSet[ex]; dup {
			return fmt.Errorf("%w: duplicate exchange %q", ErrDualLedgerInvariant, ex)
		}
		exSet[ex] = struct{}{}
	}
	for _, want := range canonicalExchanges12 {
		if _, ok := exSet[want]; !ok {
			return fmt.Errorf("%w: missing canonical exchange %q", ErrDualLedgerInvariant, want)
		}
	}

	policy := paydual.DefaultWalletPolicy()
	if !policy.FreeWithoutWallet || policy.AutoPayEnabled {
		return fmt.Errorf("%w: default wallet policy must allow free without wallet and disable auto-pay", ErrDualLedgerInvariant)
	}
	decision, err := paydual.CheckPayment(policy, "", 0, false)
	if err != nil || !decision.Allowed || decision.Mode != paydual.ModeFreeNoWallet {
		return fmt.Errorf("%w: zero-wallet free request rejected: %v", ErrDualLedgerInvariant, err)
	}
	if _, err := paydual.CheckPayment(policy, "wallet-1", 10, true); !errors.Is(err, paydual.ErrAutoPayDisabled) {
		return fmt.Errorf("%w: auto-pay must fail closed by default, got %v", ErrDualLedgerInvariant, err)
	}
	return nil
}

// VerifyApprovalNTI69Envelope validates NTI-69 raw-action-first presentation,
// untrusted model-summary labeling, nonce/expiry checks, and constant-time
// digest matching against expectedActionSHA256.
func VerifyApprovalNTI69Envelope(env ApprovalNTI69Envelope, expectedActionSHA256 string, nowEpochS int64) error {
	if env.Schema != "" && env.Schema != ApprovalNTI69SchemaV1 {
		return fmt.Errorf("%w: schema must be %q", ErrInvalidApproval, ApprovalNTI69SchemaV1)
	}
	// SECURITY: raw command must always be shown before any model summary (NTI-69, OWASP LLM06).
	if !env.RawActionFirst {
		return ErrRawActionMustBeFirst
	}
	if env.RawAction == "" || len(env.RawAction) > MaxRawActionBytes {
		return fmt.Errorf("%w: raw_action must be 1..%d bytes", ErrInvalidApproval, MaxRawActionBytes)
	}
	if len(env.ModelSummary) > MaxSummaryBytes {
		return fmt.Errorf("%w: model_summary exceeds %d bytes", ErrInvalidApproval, MaxSummaryBytes)
	}
	if env.ModelSummaryLabel != UntrustedSummaryLabel {
		return fmt.Errorf("%w: %w", ErrInvalidApproval, ErrInvalidSummaryLabel)
	}
	if !isValidASCIIID(env.Nonce, MaxNonceBytes) {
		return fmt.Errorf("%w: invalid nonce", ErrInvalidApproval)
	}
	if env.ExpiresAtEpochS <= nowEpochS {
		return ErrApprovalExpired
	}
	if !isLowerHexSHA256(env.ActionSHA256) || !isLowerHexSHA256(expectedActionSHA256) {
		return fmt.Errorf("%w: invalid sha256 hex digest", ErrInvalidApproval)
	}
	// SECURITY: constant-time digest equality check avoids timing side channels (CWE-208).
	if subtle.ConstantTimeCompare([]byte(env.ActionSHA256), []byte(expectedActionSHA256)) != 1 {
		return ErrActionDigestMismatch
	}
	return nil
}

// VerifyApprovalNTI69WithRawHash computes SHA-256 over env.RawAction and
// enforces that env.ActionSHA256 matches the exact raw command bytes.
func VerifyApprovalNTI69WithRawHash(env ApprovalNTI69Envelope, nowEpochS int64) error {
	sum := sha256.Sum256([]byte(env.RawAction))
	actual := hex.EncodeToString(sum[:])
	return VerifyApprovalNTI69Envelope(env, actual, nowEpochS)
}

// VerifyPublicAdvertListing validates a PublicAdvertListing against ADR-039 /
// ADR-054 rules (via internal/advertslice) and DualLedger chain rules (via internal/paydual).
func VerifyPublicAdvertListing(l PublicAdvertListing) (advertslice.AdvertCheck, error) {
	if !isPrintableBounded(l.DisplayName, MaxAdvertNameBytes) {
		return advertslice.AdvertCheck{}, fmt.Errorf("%w: invalid display_name", ErrInvalidAdvertListing)
	}
	if l.Region != "" && !isValidASCIIID(l.Region, MaxAdvertNameBytes) {
		return advertslice.AdvertCheck{}, fmt.Errorf("%w: invalid region", ErrInvalidAdvertListing)
	}
	if len(l.ModelTags) > MaxAdvertTags {
		return advertslice.AdvertCheck{}, fmt.Errorf("%w: too many model_tags", ErrInvalidAdvertListing)
	}
	for _, tag := range l.ModelTags {
		if !isValidASCIIID(tag, MaxAdvertNameBytes) {
			return advertslice.AdvertCheck{}, fmt.Errorf("%w: invalid model_tag %q", ErrInvalidAdvertListing, tag)
		}
	}
	// SECURITY: free-without-wallet consumers must not be locked out by wallet_required=true with free_tier_enabled=true.
	if l.FreeTierEnabled && l.WalletRequired {
		return advertslice.AdvertCheck{}, fmt.Errorf("%w: free tier listing cannot require a wallet", ErrInvalidAdvertListing)
	}
	reg := paydual.DefaultChainRegistry()
	if len(l.AcceptedChainIDs) > paydual.MaxChains {
		return advertslice.AdvertCheck{}, fmt.Errorf("%w: accepted_chain_ids exceeds %d", ErrInvalidAdvertListing, paydual.MaxChains)
	}
	seenChains := make(map[string]struct{}, len(l.AcceptedChainIDs))
	for _, cid := range l.AcceptedChainIDs {
		if _, dup := seenChains[cid]; dup {
			return advertslice.AdvertCheck{}, fmt.Errorf("%w: duplicate chain %q", ErrInvalidAdvertListing, cid)
		}
		seenChains[cid] = struct{}{}
		if spec, ok := reg.Lookup(cid); !ok || !spec.Enabled {
			return advertslice.AdvertCheck{}, fmt.Errorf("%w: unknown or disabled chain %q", ErrInvalidAdvertListing, cid)
		}
	}
	check, err := advertslice.VerifyP2PAdvert(advertslice.AdvertPayload{
		NodeID:    l.NodeID,
		Role:      l.Role,
		OS:        l.OS,
		OpenSlots: l.OpenSlots,
	})
	if err != nil {
		return advertslice.AdvertCheck{}, fmt.Errorf("%w: %w", ErrInvalidAdvertListing, err)
	}
	return check, nil
}

// UnmarshalPublicAdvertListing strictly decodes and validates a JSON PublicAdvertListing.
func UnmarshalPublicAdvertListing(raw []byte) (PublicAdvertListing, advertslice.AdvertCheck, error) {
	if len(raw) == 0 {
		return PublicAdvertListing{}, advertslice.AdvertCheck{}, fmt.Errorf("%w: empty payload", ErrInvalidAdvertListing)
	}
	if len(raw) > MaxAdvertBytes {
		return PublicAdvertListing{}, advertslice.AdvertCheck{}, fmt.Errorf("%w: advert payload %d bytes exceeds %d cap", ErrCorpusLimitExceeded, len(raw), MaxAdvertBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var listing PublicAdvertListing
	if err := dec.Decode(&listing); err != nil {
		return PublicAdvertListing{}, advertslice.AdvertCheck{}, fmt.Errorf("%w: %v", ErrInvalidAdvertListing, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return PublicAdvertListing{}, advertslice.AdvertCheck{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidAdvertListing)
	}
	check, err := VerifyPublicAdvertListing(listing)
	if err != nil {
		return PublicAdvertListing{}, advertslice.AdvertCheck{}, err
	}
	return listing, check, nil
}

type corpusWire struct {
	Schema             string          `json:"schema"`
	GeneratedUTC       string          `json:"generated_utc"`
	Purpose            string          `json:"purpose"`
	WaitStateV1        waitCorpus      `json:"wait_state_v1"`
	PhysicsTelemetryV1 physicsCorpus   `json:"physics_telemetry_v1"`
	ApprovalNTI69V1    approvalCorpus  `json:"approval_nti69_v1"`
	Extra              json.RawMessage `json:"-"`
}

type waitCorpus struct {
	Schema            string        `json:"schema"`
	MaxTimerSecs      uint64        `json:"max_timer_secs"`
	MaxParallelTimers int           `json:"max_parallel_timers"`
	ValidParallelCase waitValidCase `json:"valid_parallel_case"`
	NegativeCases     []waitNegCase `json:"negative_cases"`
}

type waitValidCase struct {
	SessionID                 string                    `json:"session_id"`
	Timers                    []waitboard.WaitTimerSpec `json:"timers"`
	Subtasks                  []waitboard.DAGSubtask    `json:"subtasks"`
	ExpectedSelectedSubtaskID string                    `json:"expected_selected_subtask_id"`
	ExpectedSkippedInterrupt  int                       `json:"expected_skipped_interrupting"`
	EarlyWakeEvent            string                    `json:"early_wake_event"`
	ExpectedSelectedAfterWake string                    `json:"expected_selected_after_wake"`
}

type waitNegCase struct {
	ID                        string                   `json:"id"`
	Timer                     *waitboard.WaitTimerSpec `json:"timer,omitempty"`
	ActiveTimerCount          int                      `json:"active_timer_count,omitempty"`
	Subtasks                  []waitboard.DAGSubtask   `json:"subtasks,omitempty"`
	ExpectedError             string                   `json:"expected_error,omitempty"`
	ExpectedSelectedSubtaskID *string                  `json:"expected_selected_subtask_id,omitempty"`
	ExpectedSkippedInterrupt  int                      `json:"expected_skipped_interrupting,omitempty"`
}

type physicsCorpus struct {
	Schema                string           `json:"schema"`
	MG1Cs2Default         float64          `json:"mg1_cs2_default"`
	RhoLoadShedThreshold  float64          `json:"rho_load_shed_threshold"`
	MinFreeOSRAMMiB       uint64           `json:"min_free_os_ram_mib"`
	NVMeMinWriteBufferGiB uint64           `json:"nvme_min_write_buffer_gib"`
	HealthyCase           physicsValidCase `json:"healthy_case"`
	NegativeCases         []physicsNegCase `json:"negative_cases"`
}

type physicsValidCase struct {
	UtilizationRho       float64                `json:"utilization_rho"`
	Cs2                  float64                `json:"cs2"`
	FreeOSRAMMiB         uint64                 `json:"free_os_ram_mib"`
	NVMeFreeGiB          uint64                 `json:"nvme_free_gib"`
	LoopCountsInBatch    []uint32               `json:"loop_counts_in_batch"`
	KVBucketsBytes       physicstelem.KVBuckets `json:"kv_buckets_bytes"`
	ExpectedTotalKVBytes uint64                 `json:"expected_total_kv_bytes"`
	ExpectedLoadShed429  bool                   `json:"expected_load_shed_429"`
	ExpectedFLM05Paused  bool                   `json:"expected_flm05_paused"`
	ExpectedKPoolHomogen bool                   `json:"expected_k_pool_homogeneous"`
}

type physicsNegCase struct {
	ID                   string   `json:"id"`
	UtilizationRho       *float64 `json:"utilization_rho,omitempty"`
	FreeOSRAMMiB         *uint64  `json:"free_os_ram_mib,omitempty"`
	LoopCountsInBatch    []uint32 `json:"loop_counts_in_batch,omitempty"`
	NVMeFreeGiB          *uint64  `json:"nvme_free_gib,omitempty"`
	ExpectedLoadShed429  *bool    `json:"expected_load_shed_429,omitempty"`
	ExpectedFLM05Paused  *bool    `json:"expected_flm05_paused,omitempty"`
	ExpectedKPoolHomogen *bool    `json:"expected_k_pool_homogeneous,omitempty"`
	ExpectedNVMeThrottle *bool    `json:"expected_nvme_throttle,omitempty"`
}

type approvalCorpus struct {
	Schema        string            `json:"schema"`
	ValidCase     approvalValidCase `json:"valid_case"`
	NegativeCases []approvalNegCase `json:"negative_cases"`
}

type approvalValidCase struct {
	RawAction         string `json:"raw_action"`
	ModelSummary      string `json:"model_summary"`
	ModelSummaryLabel string `json:"model_summary_label"`
	RawActionFirst    bool   `json:"raw_action_first"`
	ActionSHA256      string `json:"action_sha256"`
	Nonce             string `json:"nonce"`
	ExpiresAtEpochS   int64  `json:"expires_at_epoch_s"`
	NowEpochS         int64  `json:"now_epoch_s"`
	ExpectedValid     bool   `json:"expected_valid"`
}

type approvalNegCase struct {
	ID                   string `json:"id"`
	RawAction            string `json:"raw_action,omitempty"`
	ModelSummary         string `json:"model_summary,omitempty"`
	RawActionFirst       *bool  `json:"raw_action_first,omitempty"`
	ExpiresAtEpochS      *int64 `json:"expires_at_epoch_s,omitempty"`
	NowEpochS            *int64 `json:"now_epoch_s,omitempty"`
	ExpectedActionSHA256 string `json:"expected_action_sha256,omitempty"`
	ActualActionSHA256   string `json:"actual_action_sha256,omitempty"`
	ExpectedError        string `json:"expected_error"`
}

// VerifyContractCorpusJSON strictly decodes and executes a
// nexus.cross-language-contracts.v1 JSON fixture across waitboard,
// physicstelem, and NTI-69 approval verification.
func VerifyContractCorpusJSON(raw []byte) (CorpusReport, error) {
	if len(raw) == 0 {
		return CorpusReport{}, fmt.Errorf("%w: empty corpus", ErrInvalidCorpus)
	}
	if len(raw) > MaxCorpusBytes {
		return CorpusReport{}, fmt.Errorf("%w: corpus %d bytes exceeds %d cap", ErrCorpusLimitExceeded, len(raw), MaxCorpusBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c corpusWire
	if err := dec.Decode(&c); err != nil {
		return CorpusReport{}, fmt.Errorf("%w: %v", ErrInvalidCorpus, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return CorpusReport{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidCorpus)
	}
	if c.Schema != "nexus.cross-language-contracts.v1" {
		return CorpusReport{}, fmt.Errorf("%w: unexpected schema %q", ErrInvalidCorpus, c.Schema)
	}

	var report CorpusReport
	var err error
	if report.WaitStateChecks, err = verifyWaitCorpus(c.WaitStateV1); err != nil {
		return CorpusReport{}, err
	}
	if report.PhysicsChecks, err = verifyPhysicsCorpus(c.PhysicsTelemetryV1); err != nil {
		return CorpusReport{}, err
	}
	if report.ApprovalNTI69Checks, err = verifyApprovalCorpus(c.ApprovalNTI69V1); err != nil {
		return CorpusReport{}, err
	}
	return report, nil
}

func verifyWaitCorpus(wc waitCorpus) (int, error) {
	if wc.Schema != waitboard.WaitStateSchemaV1 || wc.MaxTimerSecs != waitboard.MaxDAGTimerSecs || wc.MaxParallelTimers != waitboard.MaxDAGTimersPerSession {
		return 0, fmt.Errorf("%w: wait_state_v1 constants drifted", ErrInvalidCorpus)
	}
	checks := 0
	vc := wc.ValidParallelCase
	dag, err := waitboard.NewWaitDAG(vc.SessionID)
	if err != nil {
		return 0, fmt.Errorf("%w: wait valid session: %v", ErrInvalidCorpus, err)
	}
	for _, t := range vc.Timers {
		if err := dag.AddTimer(t); err != nil {
			return 0, fmt.Errorf("%w: wait valid timer: %v", ErrInvalidCorpus, err)
		}
	}
	for _, s := range vc.Subtasks {
		if err := dag.AddSubtask(s); err != nil {
			return 0, fmt.Errorf("%w: wait valid subtask: %v", ErrInvalidCorpus, err)
		}
	}
	res, err := dag.ScheduleNext()
	if err != nil {
		return 0, fmt.Errorf("%w: wait schedule before wake: %v", ErrInvalidCorpus, err)
	}
	if res.SelectedSubtaskID == nil || *res.SelectedSubtaskID != vc.ExpectedSelectedSubtaskID || res.SkippedInterrupting != vc.ExpectedSkippedInterrupt {
		return 0, fmt.Errorf("%w: wait valid before-wake mismatch: %+v", ErrInvalidCorpus, res)
	}
	if _, err := dag.TriggerWakeEvent(vc.EarlyWakeEvent); err != nil {
		return 0, fmt.Errorf("%w: wait wake event: %v", ErrInvalidCorpus, err)
	}
	after, err := dag.ScheduleNext()
	if err != nil {
		return 0, fmt.Errorf("%w: wait schedule after wake: %v", ErrInvalidCorpus, err)
	}
	if after.SelectedSubtaskID == nil || *after.SelectedSubtaskID != vc.ExpectedSelectedAfterWake {
		return 0, fmt.Errorf("%w: wait valid after-wake mismatch: %+v", ErrInvalidCorpus, after)
	}
	checks++

	for _, nc := range wc.NegativeCases {
		switch {
		case nc.Timer != nil:
			err := waitboard.ValidateDAGTimerSpec(*nc.Timer)
			if err == nil || !strings.Contains(err.Error(), nc.ExpectedError) {
				return 0, fmt.Errorf("%w: wait neg %q expected %q, got %v", ErrInvalidCorpus, nc.ID, nc.ExpectedError, err)
			}
		case nc.ActiveTimerCount > 0:
			d, _ := waitboard.NewWaitDAG("neg-limit")
			var lastErr error
			for i := 0; i < nc.ActiveTimerCount; i++ {
				if err := d.AddTimer(waitboard.WaitTimerSpec{
					TimerID:       fmt.Sprintf("t-%02d", i),
					DurationSecs:  60,
					RemainingSecs: 60,
					WakeOn:        []string{},
					Active:        true,
				}); err != nil {
					lastErr = err
					break
				}
			}
			if lastErr == nil || !strings.Contains(lastErr.Error(), nc.ExpectedError) {
				return 0, fmt.Errorf("%w: wait neg %q expected %q, got %v", ErrInvalidCorpus, nc.ID, nc.ExpectedError, lastErr)
			}
		case len(nc.Subtasks) > 0:
			d, _ := waitboard.NewWaitDAG("neg-fg")
			for _, s := range nc.Subtasks {
				if err := d.AddSubtask(s); err != nil {
					return 0, fmt.Errorf("%w: wait neg %q add subtask: %v", ErrInvalidCorpus, nc.ID, err)
				}
			}
			sr, err := d.ScheduleNext()
			if err != nil {
				return 0, fmt.Errorf("%w: wait neg %q schedule: %v", ErrInvalidCorpus, nc.ID, err)
			}
			if sr.SelectedSubtaskID != nil || nc.ExpectedSelectedSubtaskID != nil || sr.SkippedInterrupting != nc.ExpectedSkippedInterrupt {
				return 0, fmt.Errorf("%w: wait neg %q mismatch: %+v", ErrInvalidCorpus, nc.ID, sr)
			}
		default:
			return 0, fmt.Errorf("%w: unrecognized wait neg case %q", ErrInvalidCorpus, nc.ID)
		}
		checks++
	}
	return checks, nil
}

func verifyPhysicsCorpus(pc physicsCorpus) (int, error) {
	if pc.Schema != physicstelem.PhysicsTelemetrySchemaV1 ||
		pc.MG1Cs2Default != physicstelem.DefaultMG1Cs2 ||
		pc.RhoLoadShedThreshold != physicstelem.RhoLoadShedThreshold ||
		pc.MinFreeOSRAMMiB != physicstelem.MinFreeOSRAMMiB ||
		pc.NVMeMinWriteBufferGiB != physicstelem.MinNVMeWriteBufferGiB {
		return 0, fmt.Errorf("%w: physics_telemetry_v1 constants drifted", ErrInvalidCorpus)
	}
	checks := 0
	hc := pc.HealthyCase
	cs2 := hc.Cs2
	ev, err := physicstelem.Evaluate(physicstelem.TelemetryInput{
		Schema:            pc.Schema,
		UtilizationRho:    hc.UtilizationRho,
		Cs2:               &cs2,
		FreeOSRAMMiB:      hc.FreeOSRAMMiB,
		NVMeFreeGiB:       hc.NVMeFreeGiB,
		LoopCountsInBatch: hc.LoopCountsInBatch,
		KVBucketsBytes:    hc.KVBucketsBytes,
	})
	if err != nil {
		return 0, fmt.Errorf("%w: physics healthy eval: %v", ErrInvalidCorpus, err)
	}
	if ev.TotalKVBytes != hc.ExpectedTotalKVBytes ||
		ev.LoadShed429 != hc.ExpectedLoadShed429 ||
		ev.FLM05Paused != hc.ExpectedFLM05Paused ||
		ev.KPoolHomogeneous != hc.ExpectedKPoolHomogen {
		return 0, fmt.Errorf("%w: physics healthy mismatch: %+v", ErrInvalidCorpus, ev)
	}
	checks++

	for _, nc := range pc.NegativeCases {
		in := physicstelem.TelemetryInput{
			Schema:            pc.Schema,
			UtilizationRho:    hc.UtilizationRho,
			Cs2:               &cs2,
			FreeOSRAMMiB:      hc.FreeOSRAMMiB,
			NVMeFreeGiB:       hc.NVMeFreeGiB,
			LoopCountsInBatch: hc.LoopCountsInBatch,
			KVBucketsBytes:    hc.KVBucketsBytes,
		}
		if nc.UtilizationRho != nil {
			in.UtilizationRho = *nc.UtilizationRho
		}
		if nc.FreeOSRAMMiB != nil {
			in.FreeOSRAMMiB = *nc.FreeOSRAMMiB
		}
		if len(nc.LoopCountsInBatch) > 0 {
			in.LoopCountsInBatch = nc.LoopCountsInBatch
		}
		if nc.NVMeFreeGiB != nil {
			in.NVMeFreeGiB = *nc.NVMeFreeGiB
		}
		res, err := physicstelem.Evaluate(in)
		if err != nil {
			return 0, fmt.Errorf("%w: physics neg %q eval: %v", ErrInvalidCorpus, nc.ID, err)
		}
		if nc.ExpectedLoadShed429 != nil && res.LoadShed429 != *nc.ExpectedLoadShed429 {
			return 0, fmt.Errorf("%w: physics neg %q load_shed mismatch", ErrInvalidCorpus, nc.ID)
		}
		if nc.ExpectedFLM05Paused != nil && res.FLM05Paused != *nc.ExpectedFLM05Paused {
			return 0, fmt.Errorf("%w: physics neg %q flm05 mismatch", ErrInvalidCorpus, nc.ID)
		}
		if nc.ExpectedKPoolHomogen != nil && res.KPoolHomogeneous != *nc.ExpectedKPoolHomogen {
			return 0, fmt.Errorf("%w: physics neg %q k_pool mismatch", ErrInvalidCorpus, nc.ID)
		}
		if nc.ExpectedNVMeThrottle != nil && res.NVMeThrottle != *nc.ExpectedNVMeThrottle {
			return 0, fmt.Errorf("%w: physics neg %q nvme mismatch", ErrInvalidCorpus, nc.ID)
		}
		checks++
	}
	return checks, nil
}

func verifyApprovalCorpus(ac approvalCorpus) (int, error) {
	if ac.Schema != ApprovalNTI69SchemaV1 {
		return 0, fmt.Errorf("%w: approval_nti69_v1 schema drifted", ErrInvalidCorpus)
	}
	checks := 0
	vc := ac.ValidCase
	env := ApprovalNTI69Envelope{
		Schema:            ac.Schema,
		RawAction:         vc.RawAction,
		ModelSummary:      vc.ModelSummary,
		ModelSummaryLabel: vc.ModelSummaryLabel,
		RawActionFirst:    vc.RawActionFirst,
		ActionSHA256:      vc.ActionSHA256,
		Nonce:             vc.Nonce,
		ExpiresAtEpochS:   vc.ExpiresAtEpochS,
	}
	err := VerifyApprovalNTI69Envelope(env, vc.ActionSHA256, vc.NowEpochS)
	if (err == nil) != vc.ExpectedValid {
		return 0, fmt.Errorf("%w: approval valid case unexpected error: %v", ErrInvalidCorpus, err)
	}
	checks++

	for _, nc := range ac.NegativeCases {
		testEnv := env
		now := vc.NowEpochS
		expectedDigest := vc.ActionSHA256
		if nc.RawAction != "" {
			testEnv.RawAction = nc.RawAction
		}
		if nc.ModelSummary != "" {
			testEnv.ModelSummary = nc.ModelSummary
		}
		if nc.RawActionFirst != nil {
			testEnv.RawActionFirst = *nc.RawActionFirst
		}
		if nc.ExpiresAtEpochS != nil {
			testEnv.ExpiresAtEpochS = *nc.ExpiresAtEpochS
		}
		if nc.NowEpochS != nil {
			now = *nc.NowEpochS
		}
		if nc.ExpectedActionSHA256 != "" {
			expectedDigest = nc.ExpectedActionSHA256
		}
		if nc.ActualActionSHA256 != "" {
			testEnv.ActionSHA256 = nc.ActualActionSHA256
		}
		err := VerifyApprovalNTI69Envelope(testEnv, expectedDigest, now)
		if err == nil || !strings.Contains(err.Error(), nc.ExpectedError) {
			return 0, fmt.Errorf("%w: approval neg %q expected %q, got %v", ErrInvalidCorpus, nc.ID, nc.ExpectedError, err)
		}
		checks++
	}
	return checks, nil
}

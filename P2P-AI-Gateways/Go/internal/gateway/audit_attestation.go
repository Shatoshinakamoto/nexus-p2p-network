package gateway

// audit_attestation.go - A-1 & A-3: Signed audit attestation export binding polyglot/kernel
// audit playbook results and the MCP session policy envelope (`validateMcpSessionPolicy` parity
// with nexus-engine) under a domain-separated Ed25519 signature.
//
// Security controls:
//   - CWE-345 / CWE-347: NEXUS-AUDIT-ATTEST-V1\n domain separation, canonical JSON encoding,
//     strict schema, SHA-256 digest, and Ed25519 verification before accepting any attestation.
//   - CWE-250 / CWE-636: fail-closed enforcement that any linux_kernel stack requires microVM
//     isolation and disables network egress inside the envelope.
//   - CWE-20: allow-listed route modes ("peer" | "local" | "hybrid") and bounded string lengths.
// Dependencies: standard library only.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	// AuditAttestationSchema identifies the versioned attestation statement format.
	AuditAttestationSchema = "nexus-audit-attestation/v1"
	// AuditAttestationDomain separates attestation signatures from all other Ed25519 contexts.
	AuditAttestationDomain = "NEXUS-AUDIT-ATTEST-V1\n"
)

var (
	attestDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	attestRoutes   = []string{"peer", "local", "hybrid"}
)

// AuditSessionEnvelope persists the validated MCP/sandbox session policy (A-3 parity with Engine).
type AuditSessionEnvelope struct {
	Model           string `json:"model"`
	RouteMode       string `json:"route_mode"` // peer | local | hybrid
	SandboxBackend  string `json:"sandbox_backend"`
	AllowNetwork    bool   `json:"allow_network"`
	AllowLocalMcp   bool   `json:"allow_local_mcp"`
	RequireApproval bool   `json:"require_approval"`
	FilesystemScope string `json:"filesystem_scope"`
}

// Validate checks bounds, route mode, and fail-closed containment invariants on the envelope.
func (e AuditSessionEnvelope) Validate() error {
	if strings.TrimSpace(e.Model) == "" || len(e.Model) > 128 {
		return errors.New("envelope.model must be 1..128 bytes")
	}
	if !slices.Contains(attestRoutes, e.RouteMode) {
		return errors.New("envelope.route_mode must be peer, local, or hybrid")
	}
	switch e.SandboxBackend {
	case SandboxBackendBubblewrap, SandboxBackendPodman, SandboxBackendDocker, SandboxBackendQemuMicro:
	default:
		return errors.New("envelope.sandbox_backend is unsupported")
	}
	if e.RouteMode == "peer" && e.AllowLocalMcp && !e.RequireApproval {
		return errors.New("peer route with local MCP access requires explicit approval")
	}
	if len(e.FilesystemScope) > 256 || strings.Contains(e.FilesystemScope, "..") {
		return errors.New("envelope.filesystem_scope is invalid")
	}
	return nil
}

// AuditAttestationStatement binds a playbook plan, SARIF receipt digest, and session envelope.
type AuditAttestationStatement struct {
	Schema              string               `json:"schema"`
	Target              string               `json:"target"`
	Stacks              []string             `json:"stacks"`
	RequiresMicroVM     bool                 `json:"requires_microvm"`
	StageCount          int                  `json:"stage_count"`
	ReceiptDigestSHA256 string               `json:"receipt_digest_sha256"`
	Envelope            AuditSessionEnvelope `json:"envelope"`
	IssuedAtUnix        int64                `json:"issued_at_unix"`
}

// Validate enforces schema, digest, envelope, and kernel microVM containment rules.
func (s AuditAttestationStatement) Validate() error {
	if s.Schema != AuditAttestationSchema {
		return errors.New("unexpected attestation schema")
	}
	if err := validateAuditText("target", s.Target, 256); err != nil {
		return err
	}
	if len(s.Stacks) == 0 || len(s.Stacks) > 32 {
		return errors.New("stacks must contain 1..32 entries")
	}
	if s.StageCount < 0 || s.StageCount > 256 {
		return errors.New("stage_count out of bounds")
	}
	if !attestDigestRe.MatchString(s.ReceiptDigestSHA256) {
		return errors.New("receipt_digest_sha256 must be 64 lowercase hex characters")
	}
	if s.IssuedAtUnix <= 0 {
		return errors.New("issued_at_unix must be positive")
	}
	if err := s.Envelope.Validate(); err != nil {
		return err
	}
	hasKernel := slices.Contains(s.Stacks, "linux_kernel")
	if hasKernel {
		if !s.RequiresMicroVM || s.Envelope.SandboxBackend != SandboxBackendQemuMicro {
			return errors.New("linux_kernel audit attestation requires qemu-microvm isolation")
		}
		if s.Envelope.AllowNetwork {
			return errors.New("linux_kernel audit attestation prohibits network egress")
		}
	}
	return nil
}

// SignedAuditAttestation is the portable JSON export verified with an Ed25519 public key.
type SignedAuditAttestation struct {
	Domain          string                    `json:"domain"`
	Statement       AuditAttestationStatement `json:"statement"`
	StatementSHA256 string                    `json:"statement_sha256"`
	SignerPublicHex string                    `json:"signer_public_hex"`
	SignatureHex    string                    `json:"signature_hex"`
}

func canonicalStatementBytes(s AuditAttestationStatement) ([]byte, string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// SignAuditAttestation validates and signs stmt under AuditAttestationDomain.
func SignAuditAttestation(priv ed25519.PrivateKey, stmt AuditAttestationStatement) (SignedAuditAttestation, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedAuditAttestation{}, errors.New("invalid Ed25519 private key")
	}
	if err := stmt.Validate(); err != nil {
		return SignedAuditAttestation{}, err
	}
	raw, digest, err := canonicalStatementBytes(stmt)
	if err != nil {
		return SignedAuditAttestation{}, err
	}
	msg := append([]byte(AuditAttestationDomain), raw...)
	sig := ed25519.Sign(priv, msg)
	pub := priv.Public().(ed25519.PublicKey)
	return SignedAuditAttestation{
		Domain:          AuditAttestationDomain,
		Statement:       stmt,
		StatementSHA256: digest,
		SignerPublicHex: hex.EncodeToString(pub),
		SignatureHex:    hex.EncodeToString(sig),
	}, nil
}

// VerifyAuditAttestation checks domain, invariants, canonical digest, and Ed25519 signature.
func VerifyAuditAttestation(pub ed25519.PublicKey, signed SignedAuditAttestation) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}
	if signed.Domain != AuditAttestationDomain {
		return errors.New("unexpected attestation domain")
	}
	if signed.SignerPublicHex != hex.EncodeToString(pub) {
		return errors.New("attestation signer mismatch")
	}
	if err := signed.Statement.Validate(); err != nil {
		return err
	}
	raw, digest, err := canonicalStatementBytes(signed.Statement)
	if err != nil {
		return err
	}
	if signed.StatementSHA256 != digest {
		return errors.New("attestation statement digest mismatch")
	}
	sig, err := hex.DecodeString(signed.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed attestation signature")
	}
	msg := append([]byte(AuditAttestationDomain), raw...)
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("invalid attestation signature")
	}
	return nil
}

// KernelPatchFixturePaths returns defensive Linux kernel/eBPF fixture filenames for audit planning tests.
func KernelPatchFixturePaths() []string {
	return []string{
		"linux/kernel/sched/core.c",
		"patches/0001-sched-bounds.patch",
		"net/bpf/verifier.c",
		"Kconfig",
	}
}

// =============================================================================
// File: P2P-AI-Gateways/Go/internal/openlife/proofs.go
// Purpose: Clean-room patterns from the miuuyy/Octopus-SI-OS (947f799, MIT) audit:
//   1. Pure recomputed effective-grant intersection (never trust mutable run state).
//   2. Content-addressed capability-amendment proof envelopes (<=64 KiB inline,
//      >64 KiB SHA-256 blob ref with symlink refusal & readback digest check).
//   3. Non-blocking memory.capture.error poison-pill settlement record.
// Security: CWE-59 (symlink refusal), CWE-285/863, CWE-345, CWE-400.
// =============================================================================

package openlife

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	MaxInlineProofBytes = 64 * 1024
	MaxBlobProofBytes   = 16 * 1024 * 1024
)

// GrantRefusal records a capability rejected during deterministic grant recomputation.
type GrantRefusal struct {
	Capability      string `json:"capability"`
	Reason          string `json:"reason"`
	NarrowedAtLayer string `json:"narrowed_at_layer"`
}

// RecomputeGrantRequest carries immutable inputs for pure grant intersection.
type RecomputeGrantRequest struct {
	WorkerCeiling []string   `json:"worker_ceiling"`
	EEChain       [][]string `json:"ee_chain"`
	RunBindings   []string   `json:"run_bindings"`
	Requested     []string   `json:"requested"`
}

// EffectiveGrant reports exact admitted capabilities and explicit refusal records.
type EffectiveGrant struct {
	Granted  []string       `json:"granted"`
	Refusals []GrantRefusal `json:"refusals"`
}

func toCapSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}

// RecomputeEffectiveGrant deterministically intersects worker ceiling, every nested EE
// scope (narrowing-only), and run bindings. Never mutates or reads cached policy outputs.
func RecomputeEffectiveGrant(req RecomputeGrantRequest) EffectiveGrant {
	ceiling := toCapSet(req.WorkerCeiling)
	allowed := make(map[string]struct{}, len(ceiling))
	for k := range ceiling {
		allowed[k] = struct{}{}
	}
	eeSets := make([]map[string]struct{}, 0, len(req.EEChain))
	for _, scope := range req.EEChain {
		set := toCapSet(scope)
		for k := range allowed {
			if _, ok := set[k]; !ok {
				delete(allowed, k)
			}
		}
		eeSets = append(eeSets, set)
	}
	bindings := toCapSet(req.RunBindings)
	for k := range allowed {
		if _, ok := bindings[k]; !ok {
			delete(allowed, k)
		}
	}

	granted := []string{}
	refusals := []GrantRefusal{}
	for _, raw := range req.Requested {
		capName := strings.TrimSpace(raw)
		if capName == "" {
			continue
		}
		if _, ok := allowed[capName]; ok {
			granted = append(granted, capName)
			continue
		}
		if _, ok := ceiling[capName]; !ok {
			refusals = append(refusals, GrantRefusal{
				Capability: capName, Reason: "outside_worker_ceiling", NarrowedAtLayer: "worker_ceiling",
			})
			continue
		}
		narrowedByEE := false
		for _, s := range eeSets {
			if _, ok := s[capName]; !ok {
				narrowedByEE = true
				break
			}
		}
		if narrowedByEE {
			refusals = append(refusals, GrantRefusal{
				Capability: capName, Reason: "narrowed_by_ee_chain", NarrowedAtLayer: "ee_chain",
			})
		} else {
			refusals = append(refusals, GrantRefusal{
				Capability: capName, Reason: "missing_run_binding", NarrowedAtLayer: "run_bindings",
			})
		}
	}
	sort.Strings(granted)
	return EffectiveGrant{Granted: granted, Refusals: refusals}
}

// ProofEnvelope holds <=64 KiB inline or references a SHA-256 verified blob file.
type ProofEnvelope struct {
	Version int    `json:"version"`
	Mode    string `json:"mode"` // "inline" | "blob_ref"
	SHA256  string `json:"sha256"`
	Length  int    `json:"length"`
	Inline  []byte `json:"inline,omitempty"`
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// WriteProof stores small proofs inline and large proofs under root/<sha256> with 0600,
// refusing symlinks and verifying readback digest.
func WriteProof(root string, payload []byte) (ProofEnvelope, error) {
	if len(payload) == 0 || len(payload) > MaxBlobProofBytes {
		return ProofEnvelope{}, fmt.Errorf("proof length must be in 1..%d", MaxBlobProofBytes)
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	if len(payload) <= MaxInlineProofBytes {
		cp := append([]byte(nil), payload...)
		return ProofEnvelope{Version: 1, Mode: "inline", SHA256: digest, Length: len(payload), Inline: cp}, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		return ProofEnvelope{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ProofEnvelope{}, errors.New("proof root must be a real non-symlink directory")
	}
	dst := filepath.Join(root, digest)
	if st, err := os.Lstat(dst); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return ProofEnvelope{}, errors.New("refusing symlink proof target")
		}
		// Never overwrite existing proof; verify it matches exactly.
		if _, rerr := ReadAndVerifyProof(root, ProofEnvelope{Version: 1, Mode: "blob_ref", SHA256: digest, Length: len(payload)}); rerr != nil {
			return ProofEnvelope{}, rerr
		}
		return ProofEnvelope{Version: 1, Mode: "blob_ref", SHA256: digest, Length: len(payload)}, nil
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ProofEnvelope{}, err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return ProofEnvelope{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return ProofEnvelope{}, err
	}
	if err := f.Close(); err != nil {
		return ProofEnvelope{}, err
	}
	env := ProofEnvelope{Version: 1, Mode: "blob_ref", SHA256: digest, Length: len(payload)}
	if _, err := ReadAndVerifyProof(root, env); err != nil {
		return ProofEnvelope{}, err
	}
	return env, nil
}

// ReadAndVerifyProof fails closed on invalid version, bad digest, symlink, or length mismatch.
func ReadAndVerifyProof(root string, env ProofEnvelope) ([]byte, error) {
	if env.Version != 1 || !isHexSHA256(env.SHA256) || env.Length <= 0 || env.Length > MaxBlobProofBytes {
		return nil, errors.New("invalid proof envelope")
	}
	var data []byte
	switch env.Mode {
	case "inline":
		if env.Length > MaxInlineProofBytes || len(env.Inline) != env.Length {
			return nil, errors.New("inline proof size mismatch")
		}
		data = append([]byte(nil), env.Inline...)
	case "blob_ref":
		rinfo, err := os.Lstat(root)
		if err != nil {
			return nil, err
		}
		if rinfo.Mode()&os.ModeSymlink != 0 || !rinfo.IsDir() {
			return nil, errors.New("proof root must be a real non-symlink directory")
		}
		target := filepath.Join(root, env.SHA256)
		pinfo, err := os.Lstat(target)
		if err != nil {
			return nil, err
		}
		if pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.Mode().IsRegular() {
			return nil, errors.New("proof blob must be a regular non-symlink file")
		}
		if pinfo.Size() != int64(env.Length) {
			return nil, errors.New("proof blob length mismatch")
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		data = raw
	default:
		return nil, fmt.Errorf("unknown proof mode %q", env.Mode)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return nil, errors.New("proof digest mismatch")
	}
	return data, nil
}

// CaptureErrorRecord settles malformed/refused observer outcomes without blocking the queue.
type CaptureErrorRecord struct {
	Kind             string `json:"kind"`
	SourceSeq        uint64 `json:"source_seq"`
	Reason           string `json:"reason"`
	BlocksQueue      bool   `json:"blocks_queue"`
	EmitsSuccessMark bool   `json:"emits_success_mark"`
}

func NewCaptureErrorRecord(sourceSeq uint64, reason string) (CaptureErrorRecord, error) {
	r := strings.TrimSpace(reason)
	if r == "" {
		return CaptureErrorRecord{}, errors.New("reason required")
	}
	if len(r) > 512 {
		r = r[:512]
	}
	return CaptureErrorRecord{
		Kind:             "memory.capture.error",
		SourceSeq:        sourceSeq,
		Reason:           r,
		BlocksQueue:      false,
		EmitsSuccessMark: false,
	}, nil
}

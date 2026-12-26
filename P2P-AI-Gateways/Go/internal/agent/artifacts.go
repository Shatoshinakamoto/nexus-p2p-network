package agent

// artifacts.go -- run artifact record and write_file content decoder (moved from package gateway
// agent_runs_artifacts.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).
//
// Security: padded standard base64 decoding fails closed; callers still verify path, length, and
// SHA-256 against the node reply before keeping an artifact (NIST SI-7, CWE-345, CWE-436).
// Dependencies: standard library only.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// Artifact is one kept file in a run record: the artifact id and where the run wrote it.
// Content lives in the artifact store, never in the record.
type Artifact struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Step      int    `json:"step"`
	Call      int    `json:"call"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	CreatedAt int64  `json:"created_at"`
}

// WrittenContent extracts bytes written by a write_file call ("text" UTF-8 or padded standard "base64").
func WrittenContent(args map[string]any) ([]byte, bool) {
	if s, isText := args["text"].(string); isText {
		return []byte(s), true
	}
	if s, isB64 := args["base64"].(string); isB64 {
		b, err := base64.StdEncoding.DecodeString(s)
		return b, err == nil
	}
	return nil, false
}

// VerifyArtifactMatch checks that the node's structured reply matches the path, length, and
// SHA-256 of the bytes the gateway sent (NIST SI-7, CWE-345).
func VerifyArtifactMatch(wpath string, data []byte, got map[string]any) (string, bool) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	gotPath, _ := got["path"].(string)
	gotBytes, isNum := got["bytes"].(float64)
	gotSum, _ := got["sha256"].(string)
	if wpath == "" || gotPath != wpath || !isNum || gotBytes != float64(len(data)) || gotSum != digest {
		return "", false
	}
	return digest, true
}

package agent

// io_helpers.go -- ADR-051 R-3 leaf slice extracted from gateway/agent_runs.go and agent_runs_api.go.
//
// Purpose: bounded file reading, bounded line-based agent event reading, and query limit/offset
// parsing shared by the gateway agent run handlers.
// Inputs / trust boundaries: files and event logs are size-bounded before allocating (CWE-400);
// query parameters are untrusted strings parsed against explicit bounds (CWE-20).
// Security controls:
//   - CWE-400 / CWE-770: ReadCapped enforces max+1 via io.LimitReader; ReadAgentEvents reads fixed
//     lines via bufio.Reader.ReadSlice('\n') and filters event types against an allow-list.
// Dependencies: standard library only.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
)

// ReadCapped reads a whole file of at most max bytes.
func ReadCapped(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	n, err := buf.ReadFrom(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if n > int64(max) {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return buf.Bytes(), nil
}

// ReadAgentEvents reads up to n whole lines of a run's event log, forwarding events whose type is
// listed in allowed to fn.
func ReadAgentEvents(br *bufio.Reader, n int, allowed map[string]bool, fn func(line []byte, seq int, typ string) error) (int, error) {
	read := 0
	for read < n {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return read, err
		}
		read++
		var ev struct {
			Sequence int    `json:"sequence"`
			Type     string `json:"type"`
		}
		if json.Unmarshal(line, &ev) != nil || !allowed[ev.Type] {
			continue
		}
		if err := fn(bytes.TrimRight(line, "\n"), ev.Sequence, ev.Type); err != nil {
			return read, err
		}
	}
	return read, nil
}

// ParseBoundedInt parses an optional decimal query integer within [lo, hi], returning def if empty.
func ParseBoundedInt(raw string, lo, hi, def int) (int, error) {
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("must be a whole number from %d to %d", lo, hi)
	}
	return n, nil
}

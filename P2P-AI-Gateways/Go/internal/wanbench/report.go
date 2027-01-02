// =============================================================================
// File: P2P-AI-Gateways/Go/internal/wanbench/report.go
// Purpose: Publishes raw WAN benchmark records with mandatory limitations and
//          blocks unmeasured WAN-viability claims (NEXT_TODO.md:382).
// Security:
//   - NIST AU-10 (honest evidence): rejects claims of WAN viability without
//     measured cross-host samples, raw latency arrays, and explicit limitations.
//   - CWE-20: rejects empty samples, negative RTT/throughput, or blank notes.
// =============================================================================

package wanbench

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

var (
	// ErrInvalidReport is returned for missing raw data, negative measurements, or missing limitations.
	ErrInvalidReport = errors.New("wanbench: invalid benchmark report")
	// ErrUnmeasuredClaim is returned when WAN viability is claimed without measured cross-host runs.
	ErrUnmeasuredClaim = errors.New("wanbench: WAN viability cannot be claimed without measured samples")
)

// Sample records one raw measured cross-host step.
type Sample struct {
	CrossHost      bool  `json:"cross_host"`
	RTTMicros      int64 `json:"rtt_micros"`
	TokensPerSecMi int64 `json:"tokens_per_sec_milli"`
	BytesSent      int64 `json:"bytes_sent"`
}

// Report encapsulates raw measurements, limitations, and explicit viability gating.
type Report struct {
	Environment        string   `json:"environment"`
	Limitations        []string `json:"limitations"`
	Samples            []Sample `json:"samples"`
	ClaimWANViable     bool     `json:"claim_wan_viable"`
	CrossHostSamples   int      `json:"cross_host_samples"`
	MedianRTTMicros    int64    `json:"median_rtt_micros"`
	MinThroughputMilli int64    `json:"min_throughput_milli"`
}

// Validate checks completeness and forbids claiming WAN viability without >= 5 measured cross-host samples.
func Validate(r Report) (Report, error) {
	if strings.TrimSpace(r.Environment) == "" || len(r.Limitations) == 0 || len(r.Samples) == 0 {
		return Report{}, fmt.Errorf("%w: environment, limitations, and raw samples are required", ErrInvalidReport)
	}
	for _, lim := range r.Limitations {
		if strings.TrimSpace(lim) == "" {
			return Report{}, fmt.Errorf("%w: blank limitation entry", ErrInvalidReport)
		}
	}
	cross := 0
	var minTok int64 = -1
	rtts := make([]int64, 0, len(r.Samples))
	for _, s := range r.Samples {
		if s.RTTMicros < 0 || s.TokensPerSecMi <= 0 || s.BytesSent <= 0 {
			return Report{}, fmt.Errorf("%w: invalid sample metrics", ErrInvalidReport)
		}
		if s.CrossHost {
			cross++
		}
		rtts = append(rtts, s.RTTMicros)
		if minTok == -1 || s.TokensPerSecMi < minTok {
			minTok = s.TokensPerSecMi
		}
	}
	if r.ClaimWANViable && cross < 5 {
		return Report{}, ErrUnmeasuredClaim
	}
	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	mid := len(rtts) / 2
	median := rtts[mid]
	if len(rtts)%2 == 0 {
		median = (rtts[mid-1] + rtts[mid]) / 2
	}
	out := r
	out.CrossHostSamples = cross
	out.MedianRTTMicros = median
	out.MinThroughputMilli = minTok
	return out, nil
}

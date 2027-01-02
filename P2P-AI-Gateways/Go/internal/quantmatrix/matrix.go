// =============================================================================
// File: P2P-AI-Gateways/Go/internal/quantmatrix/matrix.go
// Purpose: Generates bounded benchmark sweep matrices over quantization,
//          activation dtype, compression, batch size, and KV-cache strategy
//          (NEXT_TODO.md:392).
// Security:
//   - CWE-400: hard cap MaxMatrixPoints (256) prevents combinatorial explosion.
//   - CWE-20: rejects empty dimensions or non-positive batch sizes.
// =============================================================================

package quantmatrix

import (
	"errors"
	"fmt"
)

// MaxMatrixPoints caps generated sweep configs to prevent runaway jobs (CWE-400).
const MaxMatrixPoints = 256

// ErrInvalidMatrix is returned when sweep axes are empty, invalid, or exceed MaxMatrixPoints.
var ErrInvalidMatrix = errors.New("quantmatrix: invalid sweep matrix")

// Axes lists candidate dimensions for a distributed benchmark sweep.
type Axes struct {
	Quantizations    []string
	ActivationDtypes []string
	Compressions     []string
	BatchSizes       []int
	KVStrategies     []string
}

// Config is one concrete benchmark sweep point.
type Config struct {
	Quantization    string
	ActivationDtype string
	Compression     string
	BatchSize       int
	KVStrategy      string
}

// Expand deterministically expands Axes into concrete sweep Configs up to MaxMatrixPoints.
func Expand(a Axes) ([]Config, error) {
	if len(a.Quantizations) == 0 || len(a.ActivationDtypes) == 0 || len(a.Compressions) == 0 || len(a.BatchSizes) == 0 || len(a.KVStrategies) == 0 {
		return nil, fmt.Errorf("%w: all 5 sweep axes must be non-empty", ErrInvalidMatrix)
	}
	for _, bs := range a.BatchSizes {
		if bs <= 0 {
			return nil, fmt.Errorf("%w: batch sizes must be positive", ErrInvalidMatrix)
		}
	}
	total := len(a.Quantizations) * len(a.ActivationDtypes) * len(a.Compressions) * len(a.BatchSizes) * len(a.KVStrategies)
	if total <= 0 || total > MaxMatrixPoints {
		return nil, fmt.Errorf("%w: sweep size %d exceeds max %d", ErrInvalidMatrix, total, MaxMatrixPoints)
	}
	out := make([]Config, 0, total)
	for _, q := range a.Quantizations {
		for _, dt := range a.ActivationDtypes {
			for _, comp := range a.Compressions {
				for _, bs := range a.BatchSizes {
					for _, kv := range a.KVStrategies {
						out = append(out, Config{
							Quantization:    q,
							ActivationDtype: dt,
							Compression:     comp,
							BatchSize:       bs,
							KVStrategy:      kv,
						})
					}
				}
			}
		}
	}
	return out, nil
}

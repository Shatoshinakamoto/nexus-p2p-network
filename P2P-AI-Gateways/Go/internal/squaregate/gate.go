// Package squaregate implements the 4-Corner Speed / Accuracy / Usage /
// Hardware-Floor admission evaluator for model and task routing.
//
// Capability contract:
//   - needs: none (pure deterministic evaluation)
//   - fails: ErrInvalidThresholds
//   - provide: ValidateThresholds, Evaluate
package squaregate

import (
	"errors"
	"fmt"
)

var ErrInvalidThresholds = errors.New("squaregate: invalid thresholds")

// Corner identifies one of the 4 admission corners.
type Corner string

const (
	CornerSpeed         Corner = "speed"
	CornerAccuracy      Corner = "accuracy"
	CornerUsage         Corner = "usage"
	CornerHardwareFloor Corner = "hardware_floor"
)

// Thresholds defines the 4-corner admission bounds.
type Thresholds struct {
	MaxLatencyMs  float64
	MinAccuracy   float64
	MaxUsageRatio float64
	MinVRAMMB     int
	MinRAMMB      int
}

// Sample represents observed metrics for a candidate node or run.
type Sample struct {
	LatencyMs  float64
	Accuracy   float64
	UsageRatio float64
	VRAMMB     int
	RAMMB      int
}

// Decision is the result of evaluating a Sample against Thresholds.
type Decision struct {
	Admitted      bool
	FailedCorners []Corner
	Reasons       []string
}

// ValidateThresholds checks that Thresholds are within sane bounds.
func ValidateThresholds(t Thresholds) error {
	if t.MaxLatencyMs <= 0 {
		return fmt.Errorf("%w: MaxLatencyMs must be > 0", ErrInvalidThresholds)
	}
	if t.MinAccuracy < 0 || t.MinAccuracy > 1 {
		return fmt.Errorf("%w: MinAccuracy must be in [0, 1]", ErrInvalidThresholds)
	}
	if t.MaxUsageRatio <= 0 || t.MaxUsageRatio > 1 {
		return fmt.Errorf("%w: MaxUsageRatio must be in (0, 1]", ErrInvalidThresholds)
	}
	if t.MinVRAMMB < 0 || t.MinRAMMB < 0 {
		return fmt.Errorf("%w: hardware floor values must be >= 0", ErrInvalidThresholds)
	}
	return nil
}

// Evaluate checks all 4 corners and returns an admission Decision.
func Evaluate(sample Sample, thresholds Thresholds) (Decision, error) {
	if err := ValidateThresholds(thresholds); err != nil {
		return Decision{}, err
	}

	var failed []Corner
	var reasons []string

	if sample.LatencyMs > thresholds.MaxLatencyMs {
		failed = append(failed, CornerSpeed)
		reasons = append(reasons, fmt.Sprintf("latency %.2fms exceeds max %.2fms", sample.LatencyMs, thresholds.MaxLatencyMs))
	}
	if sample.Accuracy < thresholds.MinAccuracy {
		failed = append(failed, CornerAccuracy)
		reasons = append(reasons, fmt.Sprintf("accuracy %.4f below min %.4f", sample.Accuracy, thresholds.MinAccuracy))
	}
	if sample.UsageRatio > thresholds.MaxUsageRatio {
		failed = append(failed, CornerUsage)
		reasons = append(reasons, fmt.Sprintf("usage ratio %.4f exceeds max %.4f", sample.UsageRatio, thresholds.MaxUsageRatio))
	}
	if sample.VRAMMB < thresholds.MinVRAMMB || sample.RAMMB < thresholds.MinRAMMB {
		failed = append(failed, CornerHardwareFloor)
		reasons = append(reasons, fmt.Sprintf("hardware (VRAM=%dMB, RAM=%dMB) below floor (VRAM=%dMB, RAM=%dMB)",
			sample.VRAMMB, sample.RAMMB, thresholds.MinVRAMMB, thresholds.MinRAMMB))
	}

	return Decision{
		Admitted:      len(failed) == 0,
		FailedCorners: failed,
		Reasons:       reasons,
	}, nil
}

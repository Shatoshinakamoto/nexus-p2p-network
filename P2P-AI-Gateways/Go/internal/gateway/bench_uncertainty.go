package gateway

// bench_uncertainty.go -- how sure a benchmark score is, shown as value(se) (OMS-N3, feeding NBS).
//
// Purpose: a score without its uncertainty invites reading noise as progress. This file gives every score of the
// nexus-bench-api-v1 answer two honest numbers, both computed by this gateway from signed records:
//   - se_micro: the standard error over the items of the record (sampling: another draw of questions);
//   - repeats: when independent re-runs of the same shard exist (bench_verify.go), their mean and the standard error
//     over runs (repeat to repeat: other machines, other seeds).
// Text form: 0.5100(50) means 0.5100 with a standard error of 0.0050, the notation of the .nxs sheets.
//
// Inputs / trust boundary: item sums of records that already passed signature, model and benchmark checks
// (bench_hf_store.go). Outputs: whole numbers in millionths and a text of digits, "." and brackets.
//
// Security controls: CWE-190 (math/big for squares and products), CWE-369 (fewer than two values give no error at
// all rather than a zero, which would read as "certain"), CWE-682 (exact integers until the one final square root),
// CWE-345 (records in doubt never enter a repeat mean).
//
// Dependencies: Go standard library only.

import (
	"fmt"
	"math/big"
)

// seMicro is the standard error of the mean of n values with the given sum and sum of squares, rounded to the nearest
// whole number: sqrt((n*squares - sum^2) / (n^2 * (n-1))). ok is false below two values.
func seMicro(n int64, sum, squares *big.Int) (int64, bool) {
	if n < 2 {
		return 0, false
	}
	bn := big.NewInt(n)
	num := new(big.Int).Mul(bn, squares)
	num.Sub(num, new(big.Int).Mul(sum, sum))
	if num.Sign() < 0 { // impossible for real sums (Cauchy-Schwarz); a wrong input gets no error bar (fail closed)
		return 0, false
	}
	den := new(big.Int).Mul(bn, bn)
	den.Mul(den, big.NewInt(n-1))
	// round(sqrt(x)) = floor((floor(2*sqrt(x)) + 1) / 2), and floor(2*sqrt(x)) = isqrt(floor(4x)).
	x := num.Lsh(num, 2)
	r := new(big.Int).Sqrt(x.Quo(x, den))
	r.Add(r, big.NewInt(1))
	r.Rsh(r, 1)
	return r.Int64(), r.IsInt64()
}

// valueSE writes a score in millionths as value(se), rounded to the error's second significant digit:
// valueSE(510000, 5012) = "0.5100(50)". An error of zero is written (0): every item scored the same, which is not
// proof of certainty. Without an error (hasSE false) only the value is written.
func valueSE(value, se int64, hasSE bool) string {
	drop := 0 // how many of the six decimals are cut
	if hasSE && se > 0 {
		drop = len(fmt.Sprint(se)) - 2
		if roundTo(se, drop) >= pow10(drop+2) { // 0.000996 rounds up into another digit: 0.0010, not 0.00100
			drop++
		}
	}
	if !hasSE || se == 0 {
		drop = 0
		for v := value; drop < 5 && v%10 == 0; v /= 10 {
			drop++ // 510000 reads 0.51
		}
	}
	drop = max(0, min(drop, 5))
	places := 6 - drop
	v := roundTo(value, drop) / pow10(drop)
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	whole, frac := v/pow10(places), v%pow10(places)
	text := fmt.Sprintf("%s%d.%0*d", sign, whole, places, frac)
	if hasSE {
		text += fmt.Sprintf("(%d)", roundTo(se, drop)/pow10(drop))
	}
	return text
}

// pow10 is 10^n for 0 <= n <= 18.
func pow10(n int) int64 {
	r := int64(1)
	for ; n > 0; n-- {
		r *= 10
	}
	return r
}

// roundTo rounds v to a multiple of 10^drop, halves away from zero. drop <= 0 changes nothing.
func roundTo(v int64, drop int) int64 {
	if drop <= 0 {
		return v
	}
	p := pow10(drop)
	if v < 0 {
		return -((-v + p/2) / p * p)
	}
	return (v + p/2) / p * p
}

// repeatsView is the mean and spread of independent runs of one shard, or nil below two runs. values are the runs'
// scores in millionths.
func repeatsView(values []int64) Map {
	n := int64(len(values))
	if n < 2 {
		return nil
	}
	sum, squares := new(big.Int), new(big.Int)
	for _, v := range values {
		b := big.NewInt(v)
		sum.Add(sum, b)
		squares.Add(squares, b.Mul(b, b))
	}
	se, ok := seMicro(n, sum, squares)
	if !ok {
		return nil
	}
	mean := new(big.Int).Div(sum, big.NewInt(n)).Int64()
	return Map{"runs": n, "mean_micro": mean, "se_micro": se, "text": valueSE(mean, se, true)}
}

// seOrNil is se for JSON: null when it could not be computed, so a reader never takes "unknown" for zero.
func seOrNil(se int64, ok bool) any {
	if !ok {
		return nil
	}
	return se
}

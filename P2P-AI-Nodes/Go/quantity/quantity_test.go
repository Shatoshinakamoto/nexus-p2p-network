// File: P2P-AI-Nodes/Go/quantity/quantity_test.go
// Purpose: tests of quantities with units (OMS-N2): exact values, wrong dimension, unknown units, hostile text and a
// fuzz target. Inputs are constants; no files, no network. Security: CWE-1284, CWE-20, CWE-117 (NIST SI-10).
package quantity

import (
	"math/big"
	"strings"
	"testing"
)

func TestParseIsExact(t *testing.T) {
	for _, c := range []struct {
		text string
		dim  Dim
		want *big.Rat
	}{
		{"24GiB", Data, big.NewRat(24<<30, 1)}, {"24 GB", Data, big.NewRat(24_000_000_000, 1)}, {"8bit", Data, big.NewRat(1, 1)},
		{"0.1s", Time, big.NewRat(1, 10)}, {"20ms", Time, big.NewRat(1, 50)}, {"3µs", Time, big.NewRat(3, 1_000_000)},
		{"12.5MB/s", Rate, big.NewRat(12_500_000, 1)}, {"60kB/min", Rate, big.NewRat(1000, 1)}, {"0B", Data, new(big.Rat)},
	} {
		q, err := Parse(c.text, c.dim)
		if err != nil || q.Base().Cmp(c.want) != 0 || q.Text() != c.text {
			t.Errorf("%s: %v %v, want %v", c.text, q.Base(), err, c.want)
		}
	}
	// 100 Mbit/s written in bytes is the same speed: nothing is rounded.
	a, _ := Parse("12.5MB/s", Rate)
	if a.Cmp(12_500_000) != 0 || a.Cmp(12_500_001) != -1 || a.IsZero() || !(Quantity{}).IsZero() {
		t.Fatal("compare")
	}
}

func TestParseRefuses(t *testing.T) {
	for _, c := range []struct {
		text string
		dim  Dim
		say  string
	}{
		{"20ms", Data, "amount of data"}, {"24GiB", Time, "a time"}, {"24GiB", Rate, "data rate"}, {"1s/GB", Rate, "data rate"},
		{"1GB/GB", Rate, "data rate"}, {"24", Data, "with a unit"}, {"", Data, "with a unit"}, {"-1GB", Data, "with a unit"},
		{"1e9B", Data, "with a unit"}, {"NaN", Data, "with a unit"}, {"1,5GB", Data, "with a unit"}, {"24gib", Data, "unknown unit"},
		{"3 parsec", Time, "with a unit"}, {"3foo", Time, "unknown unit"}, {"3MB/foo", Rate, "unknown unit"},
		{"100Mbit/s", Rate, "12.5MB/s"}, {"100Mbps", Rate, "12.5MB/s"}, {"1GB\n", Data, "with a unit"},
		{"1GB<script>", Data, "with a unit"}, {strings.Repeat("9", 40) + "B", Data, "with a unit"},
	} {
		q, err := Parse(c.text, c.dim)
		if err == nil || !strings.Contains(err.Error(), c.say) || !q.IsZero() {
			t.Errorf("%q: %v, want an error with %q", c.text, err, c.say)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"24GiB", "12.5MB/s", "20 ms", "1e9B", "\x00", "9999999999999999GB"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, d := range []Dim{Data, Time, Rate} {
			q, err := Parse(s, d)
			if err != nil {
				if len(s) > 6 && strings.Contains(err.Error(), s) && !strings.Contains(ErrForm.Error()+ErrUnit.Error()+ErrBits.Error()+d.String(), s) {
					t.Fatalf("the error repeats the input %q", s) // CWE-117
				}
				continue
			}
			if q.Base().Sign() < 0 || len(q.Text()) > maxText {
				t.Fatalf("%q gave %v", s, q.Base())
			}
		}
	})
}

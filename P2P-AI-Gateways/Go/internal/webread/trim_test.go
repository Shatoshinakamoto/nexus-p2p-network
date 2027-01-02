// trim_test.go — Change.Trim keeps exactly as many lines as encoding the whole change after every line would.
package webread

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestTrimKeepsAsMuchAsLineByLine(t *testing.T) {
	build := func(added, removed int) *Change {
		c := &Change{}
		for i := range added {
			c.Added = append(c.Added, fmt.Sprintf("<a %d> %s", i, strings.Repeat("\"x", i%7)))
		}
		for i := range removed {
			c.Removed = append(c.Removed, fmt.Sprintf("r %d é", i))
		}
		return c
	}
	for _, n := range [][2]int{{0, 0}, {1, 0}, {0, 30}, {200, 3}, {50, 50}, {3, 200}} {
		for max := 0; max < 2000; max += 37 {
			got, want := build(n[0], n[1]), build(n[0], n[1])
			got.Trim(max)
			for len(want.Added)+len(want.Removed) > 0 {
				if b, _ := json.Marshal(want); len(b) <= max {
					break
				}
				l := &want.Added
				if len(want.Removed) > len(want.Added) {
					l = &want.Removed
				}
				*l = (*l)[:len(*l)-1]
				want.More++
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%v max %d: %d+%d left out %d, want %d+%d left out %d", n, max, len(got.Added), len(got.Removed), got.More,
					len(want.Added), len(want.Removed), want.More)
			}
		}
	}
}

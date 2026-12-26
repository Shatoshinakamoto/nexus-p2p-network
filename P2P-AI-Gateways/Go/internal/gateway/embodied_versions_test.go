package gateway

// embodied_versions_test.go -- the order of app versions (embodied_versions.go). The two lists are those of nexus-database
// (crates/nxdb/src/serve_votes.rs), so both commons name the same version in a warning. No secrets, no network.

import (
	"slices"
	"strings"
	"testing"
)

func TestAppVersionsAreOrderedAsPeopleReadThem(t *testing.T) {
	for _, l := range [][]string{
		strings.Fields("1 1.0 1.00 1.0.1 1.2 1.02.1 1.10 9.4 10.0 010.1 99999999999999999999999999999999999999 " +
			"100000000000000000000000000000000000000 V1 v1 v2 v10"), // the two long numbers do not fit in 64 bits (CWE-190)
		{"1.01", "1.1", "1.9", "1.10", "2.0-beta2", "2.0-beta10", "2.0-rc1", "2.0", "2.0.1", "9.0", "10.0", strings.Repeat("9", 40) + ".1"},
	} {
		for i, a := range l {
			for j, b := range l {
				c := compareAppVersions(a, b)
				if (c < 0) != (i < j) || (c > 0) != (i > j) {
					t.Errorf("%s against %s: %d", a, b, c)
				}
			}
		}
		got := slices.Clone(l)
		slices.Reverse(got)
		slices.SortFunc(got, compareAppVersions)
		if !slices.Equal(got, l) {
			t.Errorf("sorted: %v", got)
		}
	}
}

// TestCommonsWarningNamesTheNewestVersion: a pack fails on 9.0 and on 10.0. The warning names 10.0, and the versions are
// listed oldest first.
func TestCommonsWarningNamesTheNewestVersion(t *testing.T) {
	e := commonsEnv(t, "")
	id := e.call("POST", "/v1/embodied/packs", e.userKey(-1), Map{"pack": goPack(t, "excel"), "app_version": "8.0"}).json["id"].(string)
	var s resp
	for i := 0; i < 5; i++ {
		k := e.userKey(-1)
		vote(e, k, id, "8.0", 5, 0)
		vote(e, k, id, "9.0", 0, 3)
		s = vote(e, k, id, "10.0", 0, 3)
	}
	w := e.call("GET", "/v1/embodied/warnings?app=excel", e.userKey(-1), nil)
	if l := w.json["data"].([]any); len(l) != 1 || l[0].(map[string]any)["app_version"] != "10.0" {
		t.Fatalf("warning: %s", w.text)
	}
	var got []string
	for _, v := range s.json["versions"].([]any) {
		got = append(got, v.(map[string]any)["app_version"].(string))
	}
	if !slices.Equal(got, []string{"8.0", "9.0", "10.0"}) {
		t.Fatalf("versions: %v", got)
	}
}

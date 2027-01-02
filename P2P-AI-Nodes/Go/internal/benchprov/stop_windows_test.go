//go:build windows

package benchprov

// stop_windows_test.go — what startGroup promises on Windows: nothing that the runner started outlives the job, and
// --low-priority reaches the runner's children (stop_windows.go; CWE-404, CWE-400). The counterpart of stop_unix_test.go.
//
// Dependencies: Go standard library.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestRunnerJobAndPriority(t *testing.T) {
	// Without --low-priority the runner keeps the priority class of the process that starts it, which is not always
	// normal: GitHub's hosted Windows runners run job steps below normal, so there both cases expect "low".
	inherited := lowPriority()
	for _, low := range []bool{false, true} {
		gw := &fakeGW{lease: lease(1, 1)}
		srv := httptest.NewServer(gw)
		c, _ := newCfg(t, srv.URL, standin(t, "leave", ""))
		c.LowPriority = low
		out := c.RunOnce(context.Background())
		srv.Close()
		if out.Err != nil {
			t.Fatal(out.Err)
		}
		b64, _ := gw.submitted["result_b64"].(string)
		raw, _ := base64.StdEncoding.DecodeString(b64)
		var got struct {
			Left int
			Low  bool
		}
		if json.Unmarshal(raw, &got) != nil || got.Left < 2 {
			t.Fatalf("low=%v: result %q", low, raw)
		}
		if got.Low != (low || inherited) {
			t.Fatalf("low=%v (this test runs below normal: %v): the runner's child says low=%v", low, inherited, got.Low)
		}
		if !gone(got.Left) {
			t.Fatalf("low=%v: process %d still runs after the job", low, got.Left)
		}
	}
}

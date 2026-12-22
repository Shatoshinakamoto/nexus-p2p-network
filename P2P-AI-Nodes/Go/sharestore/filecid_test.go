// filecid_test.go: file CIDs equal nexus-engine `nexus-share cid` (which is pinned to Kubo 0.39), for an empty file,
// chunk edges and a tree of two levels. Vectors made 2026-12-22 with nexus-share from nexus-engine main.
package sharestore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

// patternReader gives n bytes of (i*7+3) mod 251, the pattern of the Rust tests.
func patternReader(n int) io.Reader {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*7 + 3) % 251)
	}
	return bytes.NewReader(b)
}

func TestFileCID(t *testing.T) {
	for n, want := range map[int]string{
		0:              "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
		262144:         "bafkreid3ofkvqtwnytdm4cxy3aidkhcqq6i2nv5w3nvyvfwmkuonkyqeai",
		262145:         "bafybeigrosvbbw24eykfaduzjk4rkdmyo7khbhw2ybhqz3g23oa5nsc4cm",
		300000:         "bafybeictbtt4xvvo2paxsetdbnj2idnfnw3pqr3yxrqalswxq6laktonfi",
		262144 * 174:   "bafybeianbozj5ck6khnl6h7uyn4aqb7jg7im4b2o5njwn3v27geb35gfaa",
		262144*174 + 1: "bafybeidvj3j26q7akdsouiav6qbnojd5jmzmcd7wkboreingl3guktmi7e",
		262144*175 + 9: "bafybeigecs4xdpeckxf7xqck3vikohtxc4pxcufjibu6dnmsldzdhh6kfe",
	} {
		c, size, err := FileCID(context.Background(), patternReader(n))
		if err != nil || size != int64(n) || c.String() != want {
			t.Errorf("%d bytes: %s %d %v", n, c, size, err)
		}
	}
	// Short reads (a network disk) give the same answer.
	if c, _, err := FileCID(context.Background(), iotest.HalfReader(patternReader(300000))); err != nil || c.String() != "bafybeictbtt4xvvo2paxsetdbnj2idnfnw3pqr3yxrqalswxq6laktonfi" {
		t.Errorf("short reads: %s %v", c, err)
	}
	if _, _, err := FileCID(context.Background(), iotest.ErrReader(errors.New("disk"))); err == nil || err.Error() != "read_failed" {
		t.Errorf("read error: %v", err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, _, err := FileCID(ctx, patternReader(10)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

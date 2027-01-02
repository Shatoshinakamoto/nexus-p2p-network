# Notes for 2027-01-02_120734Z_node-go_57cfac3

## 2027-01-02 12:22 UTC

The one failure is an intermittent data race in the test harness of cmd/p2preach (a buffer written by both log and fmt, forwardcmds.go:155 and tunnel.go:500), code from main that this branch does not change. The package passed 3 times in a row with -race in run 2027-01-02_121932Z_node-go_57cfac3.

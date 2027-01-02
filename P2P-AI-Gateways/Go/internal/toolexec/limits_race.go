//go:build race

package toolexec

// limits_race.go -- the hard limit on the child's private memory (RLIMIT_DATA).
//
// Used only by builds with the race detector, which are test builds. Its bookkeeping counts against the limit, so with
// the normal 512 MiB a child that starts a few threads can die with "ThreadSanitizer: out of memory". 1 GiB leaves room
// and is still below the 2 GiB that the test of the limit asks for.
const maxDataMem = 1 << 30

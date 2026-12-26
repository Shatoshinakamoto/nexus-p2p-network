//go:build linux && (amd64 || arm64)

package toolexec

// confine_linux.go -- takes every right away that a parser does not need, for the whole process (all threads).
//
// Purpose: Child calls confine before it reads a job. Afterwards the process can compute, use the memory it is allowed,
// read and write the pipes it already has, start threads of its own and exit. Every other system call fails with EPERM.
// SECURITY: an allow-list, so a new kernel call is refused by default (CWE-693). Because open, socket and execve are
// not on it there is no file, network or program to reach, whatever the container or the user the gateway runs as.
// Dependencies: golang.org/x/sys/unix for the numbers and structures.

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// allowed are the calls the Go runtime needs while it computes and reads and writes pipes.
var allowed = append([]uint32{
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_CLOSE, unix.SYS_FSTAT, unix.SYS_FCNTL,
	unix.SYS_MUNMAP, unix.SYS_MADVISE, unix.SYS_MINCORE, unix.SYS_BRK,
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
	unix.SYS_FUTEX, unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_GETTIME,
	unix.SYS_CLOCK_NANOSLEEP, unix.SYS_GETPID, unix.SYS_GETTID, unix.SYS_GETRANDOM, unix.SYS_RESTART_SYSCALL,
	unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ, unix.SYS_SET_TID_ADDRESS,
	unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EVENTFD2, unix.SYS_PIPE2,
	unix.SYS_TIMER_CREATE, unix.SYS_TIMER_SETTIME, unix.SYS_TIMER_DELETE, unix.SYS_SETITIMER,
	unix.SYS_EXIT, unix.SYS_EXIT_GROUP,
}, archAllowed...)

const (
	seccompSetModeFilter  = 1
	seccompFlagTSync      = 1
	retKill               = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	retErrno              = 0x00050000
	retAllow              = 0x7fff0000
	offNr, offArch, offA0 = 0, 4, 16 // struct seccomp_data; arguments are 64 bit, little endian
)

// filter builds the BPF program.
func filter(pid int) []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, t, f uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, Jt: t, Jf: f, K: k}
	}
	const (
		ld   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
	)
	eperm := stmt(ret, retErrno|uint32(unix.EPERM))
	p := []unix.SockFilter{
		// SECURITY: another architecture's numbers mean other calls; kill (the classic filter bypass).
		stmt(ld, offArch), jump(jeq, auditArch, 1, 0), stmt(ret, retKill),
		stmt(ld, offNr),
	}
	// A new thread is fine, a new process is not (CLONE_THREAD must be set).
	p = append(p, jump(jeq, uint32(unix.SYS_CLONE), 0, 4),
		stmt(ld, offA0), jump(jset, unix.CLONE_THREAD, 0, 1), stmt(ret, retAllow), eperm)
	// SECURITY: clone3 passes its flags in memory, where a filter cannot check them, so it stays refused. The answer is
	// "no such call" and not EPERM because the C library then starts its threads with clone, which is checked above. A
	// gateway built with cgo creates every thread that way and would stop with "pthread_create failed" otherwise.
	p = append(p, jump(jeq, uint32(unix.SYS_CLONE3), 0, 1), stmt(ret, retErrno|uint32(unix.ENOSYS)))
	// A signal only to this process itself (the runtime preempts its threads with tgkill).
	p = append(p, jump(jeq, uint32(unix.SYS_TGKILL), 0, 4),
		// #nosec G115 -- a Linux process number is positive and at most 2^22
		stmt(ld, offA0), jump(jeq, uint32(pid), 0, 1), stmt(ret, retAllow), eperm)
	// Memory, but never executable memory (no injected code).
	for _, nr := range []uint32{unix.SYS_MMAP, unix.SYS_MPROTECT} {
		p = append(p, jump(jeq, nr, 0, 4),
			stmt(ld, offA0+16), jump(jset, unix.PROT_EXEC, 1, 0), stmt(ret, retAllow), eperm)
	}
	for _, nr := range allowed {
		p = append(p, jump(jeq, nr, 0, 1), stmt(ret, retAllow))
	}
	return append(p, eperm)
}

// confine sets the limits and installs the filter on every thread.
func confine() error {
	for _, l := range []struct {
		res int
		max uint64
	}{{unix.RLIMIT_CORE, 0}, {unix.RLIMIT_FSIZE, 0}, {unix.RLIMIT_NOFILE, 32}, {unix.RLIMIT_CPU, maxCPUSec}, {unix.RLIMIT_DATA, maxDataMem}} {
		// SECURITY: hard and soft limit, so the process cannot raise it again (CWE-770).
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.max, Max: l.max}); err != nil {
			return fmt.Errorf("limit %d: %w", l.res, err)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// SECURITY: not readable by other processes of the same user (ptrace, /proc/PID/mem).
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	prog := filter(os.Getpid())
	// #nosec G115 -- the program has about 100 fixed instructions; the kernel refuses more than 4096
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	// TSYNC puts the filter and no_new_privs on all threads or fails; a positive result is a thread that could not follow.
	r, _, e := unix.RawSyscall(unix.SYS_SECCOMP, seccompSetModeFilter, seccompFlagTSync, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	if r != 0 {
		return errors.New("seccomp: a thread could not be confined")
	}
	return nil
}

// probe tries what must be impossible now.
func probe() map[string]string {
	res := map[string]string{}
	say := func(what string, err error) {
		res[what] = "allowed"
		if errors.Is(err, unix.EPERM) {
			res[what] = "denied"
		}
	}
	fd, err := unix.Open("/", unix.O_RDONLY, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	say("files", err)
	fd, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	say("network", err)
	say("programs", unix.Exec("/nonexistent", []string{"x"}, nil))
	say("signals", unix.Kill(os.Getppid(), syscall.Signal(0)))
	_, err = unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC, unix.MAP_ANON|unix.MAP_PRIVATE)
	say("executable memory", err)
	return res
}

// selfPath is the running program itself, even when its file was replaced since (CWE-367).
func selfPath() string { return "/proc/self/exe" }

//go:build linux

package linesql

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// limitASText is the address space the child may add to what the Go runtime has reserved at start, in MiB; limitCPUText the seconds
// of CPU. Strings so that a test child can be built with others (linesqltest.BuildChild).
var (
	limitASText  = "512"
	limitCPUText = "10"
)

const prSetNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS

// setLimits lowers the child's own limits (soft = hard, so they cannot be raised again): address space, CPU time (the kernel sends
// SIGKILL), no file may be written (RLIMIT_FSIZE 0; stdout is a pipe), no core file, the first pick of the OOM killer, and no new
// privileges. A limit already lower is kept. The address-space limit is relative to the size at start, as a Go process has more
// than a gigabyte reserved before it runs a line.
func setLimits() error {
	base, err := addressSpace()
	if err != nil {
		return err
	}
	room, err1 := strconv.ParseUint(limitASText, 10, 32)
	cpu, err2 := strconv.ParseUint(limitCPUText, 10, 32)
	if err1 != nil || err2 != nil || room == 0 || cpu == 0 {
		return fmt.Errorf("linesql: bad limits %q %q", limitASText, limitCPUText)
	}
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0); err != nil {
		return err
	}
	for _, l := range []struct {
		res int
		n   uint64
	}{{syscall.RLIMIT_AS, base + room<<20}, {syscall.RLIMIT_CPU, cpu}, {syscall.RLIMIT_FSIZE, 0}, {syscall.RLIMIT_CORE, 0}} {
		if err := lower(l.res, l.n); err != nil {
			return err
		}
	}
	// prctl is per thread. Without cgo the runtime can do it on every thread; with cgo it cannot, and the thread that runs the
	// child (ChildMain locks it) is enough for a process that starts no program.
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0)
	if errors.Is(errno, syscall.ENOTSUP) {
		_, _, errno = syscall.Syscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0)
	}
	if errno != 0 {
		return errno
	}
	return nil
}

// lockFiles is called once everything is open: from then on no file or socket can be opened at all.
func lockFiles() error { return lower(syscall.RLIMIT_NOFILE, 0) }

func lower(res int, n uint64) error {
	var cur syscall.Rlimit
	if err := syscall.Getrlimit(res, &cur); err != nil {
		return err
	}
	n = min(n, cur.Max)
	return syscall.Setrlimit(res, &syscall.Rlimit{Cur: n, Max: n})
}

// addressSpace is the current virtual size in bytes: the first field of /proc/self/statm is in pages.
func addressSpace() (uint64, error) {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, err
	}
	f, _, _ := strings.Cut(string(b), " ")
	pages, err := strconv.ParseUint(f, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("linesql: /proc/self/statm: %w", err)
	}
	return pages * uint64(os.Getpagesize()), nil //nolint:gosec // the page size is positive
}

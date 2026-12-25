package main

import (
	"context"
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// containerMemoryMax is where a process reads its container's memory limit (cgroup v2, on every supported system): bytes, or "max".
const containerMemoryMax = "/sys/fs/cgroup/memory.max"

// fitMemory lowers Go's memory limit (GOMEMLIMIT, about 10 % below the container's limit in core's unit) to three quarters of the
// container's limit, read from file. SQLite's caches, sorts and statements are memory of the process that Go does not count: with 200
// devices on a machine of 4 GB both together passed the container's 2 GB while every device was matched, and the kernel stopped core,
// again after each restart. Below the limit Go only collects more often; what a box keeps is far below it (500 MB with 500 devices).
func fitMemory(ctx context.Context, log *slog.Logger, file string) {
	b, err := os.ReadFile(file) //nolint:gosec // a fixed path; tests name their own
	if err != nil {
		return // no container
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || limit <= 0 {
		return // "max": the container has no limit
	}
	if want := limit / 4 * 3; debug.SetMemoryLimit(-1) > want {
		debug.SetMemoryLimit(want)
		log.InfoContext(ctx, "memory limit of the program", "container_mib", limit>>20, "go_mib", want>>20)
	}
}

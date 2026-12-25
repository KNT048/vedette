package main

import (
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

// Go's memory limit leaves a quarter of the container's limit to what Go does not count, and is never raised.
func TestFitMemory(t *testing.T) { // not parallel: the limit is the process's
	was := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(was)
	file := filepath.Join(t.TempDir(), "memory.max")
	for _, tc := range []struct {
		name, max  string
		from, want int64
	}{
		{"a 2 GB container whose unit says 1800 MiB", "2147483648\n", 1800 << 20, 1536 << 20},
		{"a 4 GB container whose unit says 3600 MiB", "4294967296\n", 3600 << 20, 3072 << 20},
		{"no GOMEMLIMIT", "2147483648\n", math.MaxInt64, 1536 << 20},
		{"a lower GOMEMLIMIT stays", "4294967296\n", 1800 << 20, 1800 << 20},
		{"a container without a limit", "max\n", 1800 << 20, 1800 << 20},
		{"no container", "", 1800 << 20, 1800 << 20},
	} {
		if tc.max == "" {
			_ = os.Remove(file)
		} else if err := os.WriteFile(file, []byte(tc.max), 0o600); err != nil {
			t.Fatal(err)
		}
		debug.SetMemoryLimit(tc.from)
		fitMemory(t.Context(), slog.New(slog.DiscardHandler), file)
		if got := debug.SetMemoryLimit(-1); got != tc.want {
			t.Errorf("%s: the limit is %d MiB, want %d", tc.name, got>>20, tc.want>>20)
		}
	}
}

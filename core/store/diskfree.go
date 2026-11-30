package store

import (
	"errors"
	"fmt"
	"syscall"
)

// DiskFree is the space an unprivileged writer may use on the filesystem of dir, in bytes.
func DiskFree(dir string) (int64, error) {
	free, _, err := DiskSpace(dir)
	return free, err
}

// DiskSpace is the space an unprivileged writer may use on the filesystem of dir (free) and the size of that filesystem (total), in
// bytes: one statfs call.
func DiskSpace(dir string) (free, total int64, err error) {
	if dir == "" {
		return 0, 0, errors.New("no data directory configured")
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, fmt.Errorf("statfs %s: %w", dir, err)
	}
	bsize := int64(st.Bsize)                                       //nolint:unconvert // Bsize differs in type between Linux and macOS
	return int64(st.Bavail) * bsize, int64(st.Blocks) * bsize, nil //nolint:gosec // block counts of a real filesystem fit
}

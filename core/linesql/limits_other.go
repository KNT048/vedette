//go:build !linux

package linesql

// The limits are Linux only: the product runs on Linux, other systems are for development.
func setLimits() error { return nil }

func lockFiles() error { return nil }

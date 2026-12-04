//go:build linux

package capture

import (
	"errors"
	"syscall"
	"testing"
)

// OpenLive on the loopback card sets the socket options and the drop counter can be read. Needs CAP_NET_RAW: skipped without it.
func TestLiveSourceReadsKernelDropsOnLoopback(t *testing.T) {
	src, err := OpenLive("lo")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, ErrNoInterface) {
			t.Skipf("cannot open a capture socket here: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = src.Close() })
	kd, ok := src.(KernelDropper)
	if !ok {
		t.Fatal("the live source must report kernel drops")
	}
	if a, b := kd.KernelDrops(), kd.KernelDrops(); b < a {
		t.Errorf("total went down: %d then %d", a, b)
	}
}

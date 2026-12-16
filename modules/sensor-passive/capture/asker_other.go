//go:build !linux

package capture

import "net/netip"

// OpenAsker is not available on this system: the sensor runs on Linux, development replays recordings.
func OpenAsker(string, netip.Addr) (Asker, error) { return nil, ErrNoLiveCapture }

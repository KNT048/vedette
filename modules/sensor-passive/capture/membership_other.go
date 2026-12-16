//go:build !linux

package capture

// JoinDiscoveryGroup is not available on this system: the sensor runs on Linux, development replays recordings.
func JoinDiscoveryGroup(string) (Membership, error) { return nil, ErrNoLiveCapture }

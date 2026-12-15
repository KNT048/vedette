package findings

import (
	"strings"
	"testing"
	"time"
)

// The "why only suspected" line says how the scan stands to the device in the words of the consent dialog: a device outside the
// automatic scope (outside the networks, added by hand, its network scan turned off) is still reached by a check a person starts once
// they confirm it; an excluded address and never scan are not.
func TestContract_WhySuspectedSaysAPickWithConsentReachesTheDevice(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for reach, want := range map[string]string{
		ScanOutside:   "asks you to confirm it first",
		ScanByHand:    "asks you to confirm it first",
		ScanDeviceOff: "asks you to confirm it first",
		ScanExcluded:  "never scanned",
		ScanNever:     "never be scanned",
	} {
		got := WhySuspected(BasisVersion, nil, true, true, reach, now)
		if !strings.Contains(got, "(none has run: ") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want it to say %q", reach, got, want)
		}
	}
	if got := WhySuspected(BasisVersion, nil, true, true, ScanExcluded, now); strings.Contains(got, "confirm it first") {
		t.Errorf("an excluded device is offered a check: %q", got)
	}
}

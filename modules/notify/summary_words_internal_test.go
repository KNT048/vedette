package notify

import (
	"strings"
	"testing"
)

// Every kind of incident has its own words where the channels and the daily summary name kinds.
func TestEveryIncidentKindHasWords(t *testing.T) {
	for _, k := range IncidentKinds {
		if got := heldKinds(map[IncidentKind]int{k: 2}); got == "" || strings.Contains(got, "other incident") {
			t.Errorf("%s in the daily summary: %q", k, got)
		}
		if triggerNames[string(k)] == "" {
			t.Errorf("%s has no trigger name", k)
		}
	}
}

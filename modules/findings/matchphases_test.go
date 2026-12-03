package findings

import (
	"strings"
	"testing"
)

// The steps of a device's match are named in order with their times; outside a match there is no recorder and marking is a no-op.
func TestMatchPhases_NamedInOrder(t *testing.T) {
	t.Parallel()
	ctx, p := withPhases(t.Context())
	phasesOf(ctx).mark("device")
	phasesOf(ctx).mark("catalogue")
	if s := p.String(); !strings.HasPrefix(s, "device=") || !strings.Contains(s, " catalogue=") {
		t.Fatalf("steps %q", s)
	}
	var none *matchPhases = phasesOf(t.Context())
	none.mark("x")
	if none != nil || none.String() != "" || none.total() != 0 {
		t.Fatal("a recorder outside a match")
	}
}

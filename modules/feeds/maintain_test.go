package feeds

import (
	"context"
	"errors"
	"testing"
	"time"
)

// An alert keeps its CVE from the prune, so a prune never runs over alerts that could not be read.
func TestUpkeepDoesNotPruneWhenTheAlertsCannotBeRead(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	gone := errors.New("the alerts cannot be read")
	e.svc.Attacked = func(context.Context, time.Time) ([]AttackSeen, error) { return nil, gone }
	if err := e.svc.maintain(t.Context(), e.clock()); !errors.Is(err, gone) {
		t.Fatalf("maintain = %v", err)
	}
}

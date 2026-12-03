package findings

import (
	"context"
	"strings"
	"time"
)

// matchPhases times the steps of one device's match (OnMatchChanged): reading the device, the catalogue, the match itself and each
// write, the writer's wait apart. A match slower than slowMatch is logged with its steps, so a slow device on a box says where its
// time went.
type matchPhases struct {
	start, last time.Time
	steps       []string
}

// slowMatch is the time past which one device's match is logged with its steps.
const slowMatch = 10 * time.Second

type phasesKey struct{}

func withPhases(ctx context.Context) (context.Context, *matchPhases) {
	now := time.Now()
	p := &matchPhases{start: now, last: now}
	return context.WithValue(ctx, phasesKey{}, p), p
}

// phasesOf is the recorder of the match ctx runs in, nil outside one (every method takes a nil recorder).
func phasesOf(ctx context.Context) *matchPhases {
	p, _ := ctx.Value(phasesKey{}).(*matchPhases)
	return p
}

// mark ends the step named name at now.
func (p *matchPhases) mark(name string) {
	if p == nil {
		return
	}
	now := time.Now()
	p.steps = append(p.steps, name+"="+now.Sub(p.last).Round(time.Millisecond).String())
	p.last = now
}

func (p *matchPhases) total() time.Duration {
	if p == nil {
		return 0
	}
	return time.Since(p.start)
}

func (p *matchPhases) String() string {
	if p == nil {
		return ""
	}
	return strings.Join(p.steps, " ")
}

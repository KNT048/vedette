package agentintake_test

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/modules/inventory"

	agentintake "github.com/knt048/vedette/modules/agent-intake"
)

// everyServer says the device of an agent (none bound in these tests) is a server.
type everyServer struct{ *inventory.Service }

func (everyServer) ServerDevices(context.Context) (map[string]bool, error) {
	return map[string]bool{"": true}, nil
}

func (w *world) quiet() map[string]health.Problem {
	w.t.Helper()
	for _, c := range w.svc.HealthChecks() {
		if c.Name != "agent-intake/agents" {
			continue
		}
		problems, known, err := c.Run(w.t.Context())
		if err != nil || !known {
			w.t.Fatal(known, err)
		}
		out := map[string]health.Problem{}
		for _, p := range problems {
			out[p.ObjectID] = p
		}
		return out
	}
	w.t.Fatal("no agents check")
	return nil
}

func TestAQuietAgentOfAComputerWaitsTwoWeeks(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	_, secret := w.token("lab", 30)
	w.enroll(secret, "laptop-1", peerA)
	for _, d := range []time.Duration{time.Hour, 3 * 24 * time.Hour, 10 * 24 * time.Hour} {
		w.clock.Advance(d)
		if got := w.quiet(); len(got) != 0 {
			t.Fatalf("a laptop away: %v", got)
		}
	}
	w.clock.Advance(2 * 24 * time.Hour)
	got := w.quiet()
	if len(got) != 1 {
		t.Fatalf("after two weeks: %v", got)
	}
	for _, p := range got {
		if p.Level != health.Low || p.Object != "laptop-1" || p.Unknown {
			t.Fatalf("%+v", p)
		}
	}
}

func TestAQuietServerAgentIsToldSoon(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *agentintake.Config) { c.Approver = everyServer{c.Approver.(*inventory.Service)} })
	_, secret := w.token("lab", 30)
	w.enroll(secret, "srv-1", peerA)
	w.clock.Advance(170 * time.Minute) // an hourly agent is quiet after three hours
	if got := w.quiet(); len(got) != 0 {
		t.Fatalf("within three of its intervals: %v", got)
	}
	w.clock.Advance(20 * time.Minute)
	got := w.quiet()
	if len(got) != 1 {
		t.Fatalf("%v", got)
	}
	for id, p := range got {
		if p.Level != health.High {
			t.Fatalf("%+v", p)
		}
		var ended health.Check
		for _, c := range w.svc.HealthChecks() {
			if c.Name == "agent-intake/agents" {
				ended = c
			}
		}
		if r, err := ended.Ended(t.Context(), p.Code, id); err != nil || r != health.EndRecovered {
			t.Fatal(r, err)
		}
		if r, err := ended.Ended(t.Context(), p.Code, "node:gone"); err != nil || r != health.EndRemoved {
			t.Fatal(r, err)
		}
	}
}

func TestAgentIntakeChecksRegisterAndAFreshBoxHasNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	reg := health.NewRegistry()
	for _, c := range w.svc.HealthChecks() {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
		if problems, known, err := c.Run(t.Context()); err != nil || !known || len(problems) != 0 {
			t.Fatal(c.Name, problems, known, err)
		}
	}
}

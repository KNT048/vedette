package response_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/health"
)

func TestAnUnreadableChannelListLeavesALineOnTheRequest(t *testing.T) {
	t.Parallel()
	e := newLinkEnv(t)
	e.note.chErr = errors.New("notify: database is locked")
	e.pending()
	if !e.logHas("request", "approval request not sent") {
		t.Fatal("the request says nothing about why no approver heard of it")
	}
}

func TestResponseChecks(t *testing.T) {
	t.Parallel()
	e := newLinkEnv(t)
	run := func(name string) []health.Problem {
		t.Helper()
		reg := health.NewRegistry()
		for _, c := range e.svc.HealthChecks() {
			if err := reg.Add(c); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range reg.Checks() {
			if c.Name == name {
				p, known, err := c.Run(e.ctx())
				if err != nil || !known {
					t.Fatal(known, err)
				}
				return p
			}
		}
		t.Fatal(name)
		return nil
	}
	a := e.pending()
	for _, name := range []string{"response/requests", "response/breaker", "response/blocklist"} {
		if p := run(name); slices.ContainsFunc(p, func(x health.Problem) bool { return !x.Unknown }) {
			t.Fatalf("an ordinary day: %s %+v", name, p)
		}
	}
	e.exec1(`UPDATE resp_actions SET status = 'failed', items = json_set(items, '$[0].status', 'failed') WHERE id = ?`, a.ID)
	if p := run("response/requests"); len(p) != 1 || p[0].ObjectID != a.ID {
		t.Fatalf("%+v", p)
	}
}

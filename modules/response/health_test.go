package response_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/modules/response"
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

// A block list with no entry, or that no firewall fetches any more, is not in use: nothing about it stays open.
func TestABlockListNobodyUsesIsNoProblem(t *testing.T) {
	t.Parallel()
	e := newLinkEnv(t)
	var list health.Check
	for _, c := range e.svc.HealthChecks() {
		if c.Name == "response/blocklist" {
			list = c
		}
	}
	answer := func(want int, end health.EndReason) {
		t.Helper()
		got, known, err := list.Run(e.ctx())
		if err != nil || !known || len(got) != want || want == 1 && got[0].Unknown {
			t.Fatalf("%+v, %v, %v", got, known, err)
		}
		if r, err := list.Ended(e.ctx(), "response.blocklist_unavailable", ""); err != nil || r != end {
			t.Fatal(r, err)
		}
	}
	if _, err := e.svc.Blocklist(e.ctx()); err != nil {
		t.Fatal(err)
	}
	answer(0, health.EndRemoved)
	fetched := func(ago time.Duration) {
		e.exec1(`UPDATE resp_blocklist SET last_fetch_at = ?`, e.clock.Now().Add(-ago).UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	e.exec1(`INSERT INTO resp_block_entries (value, request_id, item_id, source, reason, added_at, expires_at) VALUES ('203.0.113.9', ?, 'i1', 'x', 'x', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z')`, e.pending().ID)
	fetched(48 * time.Hour)
	answer(1, health.EndRecovered)
	fetched(30 * 24 * time.Hour)
	answer(0, health.EndRemoved)
}

// The box cannot read its own network while its host service is stopped, so the list cannot be served then. That is a problem of
// the list only when a firewall uses it.
func TestAListThatCannotBeServedIsAProblemOnlyWhenAFirewallUsesIt(t *testing.T) {
	t.Parallel()
	var down error
	e := newLinkEnv(t, func(c *response.Config) {
		c.HostInfra = func() ([]response.HostInfra, error) { return nil, down }
	})
	answer := func(want int) {
		t.Helper()
		for _, c := range e.svc.HealthChecks() {
			if c.Name == "response/blocklist" {
				if got, known, err := c.Run(e.ctx()); err != nil || !known || len(got) != want {
					t.Fatalf("%+v, %v, %v, want %d", got, known, err, want)
				}
			}
		}
	}
	if _, err := e.svc.Blocklist(e.ctx()); err != nil {
		t.Fatal(err)
	}
	request := e.pending().ID
	down = errors.New("the host does not answer")
	answer(0) // no entry, and no firewall ever fetched it
	e.exec1(`UPDATE resp_blocklist SET last_fetch_at = ?`, e.clock.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"))
	answer(0) // no entry
	e.exec1(`INSERT INTO resp_block_entries (value, request_id, item_id, source, reason, added_at, expires_at) VALUES ('203.0.113.9', ?, 'i1', 'x', 'x', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z')`, request)
	answer(1)
	down = nil
	answer(0)
}

package exposure

import "testing"

// A target added over existing ones takes them under it (their issues now sit under another parent): exposure says the issues changed,
// so findings reads the public issues again; an add or an edit that moves nothing says nothing.
func TestIssuesChanged_WhenTheTreeMoves(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	moved := func() int {
		e.pub.mu.Lock()
		defer e.pub.mu.Unlock()
		n := 0
		for _, ev := range e.pub.got {
			if c, ok := ev.Data.(IssuesChangedEvent); ok && ev.Name == EventIssuesChanged && c.Reason == ChangedTreeMoved {
				n++
			}
		}
		return n
	}
	shop, err := e.svc.AddDomain(e.ctx(), "admin@acme.example", "shop.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	e.addIssue(shop.ID, "k", "critical")
	if n := moved(); n != 0 {
		t.Fatalf("a first target moved nothing, yet %d events", n)
	}
	if _, err := e.svc.AddDomain(e.ctx(), "admin@acme.example", "acme.example"); err != nil {
		t.Fatal(err)
	}
	if n := moved(); n != 1 {
		t.Errorf("shop.acme.example moved under acme.example: %d events, want 1", n)
	}
	if _, err := e.svc.AddDomain(e.ctx(), "admin@acme.example", "other.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EditNode(e.ctx(), "admin@acme.example", shop.ID, NodeEdit{}); err != nil {
		t.Fatal(err)
	}
	if n := moved(); n != 1 {
		t.Errorf("an add and an edit that moved nothing: %d events, want still 1", n)
	}
}

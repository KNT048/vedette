package feeds

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// A change of the rule findings keeps older CVEs by (its Reach.Products names the rule, findings scopeRule) asks every box for one more
// fill, also a box whose devices run nothing new: the last fill's scope lacks the rule's name. After that fill nothing more is owed.
func TestOldTier_TheRuleMarkerRefetchesOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	products := []string{"acme:box"}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: products}, true, nil
	}
	owed := func() bool {
		t.Helper()
		got, err := e.svc.oldTierOwed(ctx, e.clock())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	fill := func() {
		t.Helper()
		if err := e.svc.startOldTier(ctx, e.clock()); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.oldTierRecordsDone(ctx); err != nil {
			t.Fatal(err)
		}
		if err := e.db.Write(ctx, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, e.clock().Add(time.Hour)) }); err != nil {
			t.Fatal(err)
		}
		e.setNow(e.clock().Add(2 * 24 * time.Hour))
	}
	fill() // the fill of an earlier release, before the rule had a name
	if owed() {
		t.Fatal("owed with nothing new")
	}
	products = []string{"acme:box", "rule:names-2"} // this release: the same devices, the rule named
	if !owed() {
		t.Fatal("the rule's name asked for no fill")
	}
	fill()
	if owed() {
		t.Fatal("owed again after the fill under the rule")
	}
}

// An upgrade that names a new rule owes its fill at once, inside the cooldown of the last fill; a product a device gained still waits
// the cooldown out.
func TestOldTier_ANewRuleIsNotHeldByTheCooldown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	products := []string{"acme:box", "rule:names-2"}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: products}, true, nil
	}
	if err := e.svc.startOldTier(ctx, e.clock()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.oldTierRecordsDone(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Write(ctx, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, e.clock().Add(time.Hour)) }); err != nil {
		t.Fatal(err)
	}
	e.setNow(e.clock().Add(2 * time.Hour)) // well inside everyAgeCooldown
	owed := func() bool {
		t.Helper()
		got, err := e.svc.oldTierOwed(ctx, e.clock())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if owed() {
		t.Fatal("owed with nothing new")
	}
	products = []string{"acme:box", "acme:gadget", "rule:names-2"} // a device gained a product: the cooldown holds
	if owed() {
		t.Fatal("a product a device gained refilled inside the cooldown")
	}
	products = []string{"acme:box", "rule:names-3"} // an upgrade names another rule: owed now
	if !owed() {
		t.Fatal("a new rule waited out the cooldown")
	}
}

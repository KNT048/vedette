package inventory_test

import (
	"errors"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// mergedInto is the merged_into of GET /inventory/devices/{id}'s 404 ("" when it has none).
func (e *env) mergedInto(id string) string {
	e.t.Helper()
	_, err := inventory.NewHandlers(e.svc).InventoryGetInventoryDevicesID(e.ctx(), oas.InventoryGetInventoryDevicesIDParams{ID: id})
	var a *apierr.Error
	if !errors.As(err, &a) || a.Status != 404 || a.Code != apierr.CodeNotFound {
		e.t.Fatalf("GET of %s: %v, want 404 not_found", id, err)
	}
	into, _ := a.Extra["merged_into"].(string)
	return into
}

// INV-76: the page a person has open while a rule joins its device (the SNMP read of a router makes another card answer) leads to the
// device it is now, also after that one was joined into a third.
func TestContract_INV76_AJoinedDevicesLinkLeadsToTheKeptDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(byMAC(rbBridge, observe.MAC, rbBridge, 0.9), byMAC(rbBridge, observe.Vendor, "Routerboard.com", 0.4))
	e.tick(time.Minute)
	e.record(rbMNDP()...)
	port, bridge := e.idByMAC(rbPort), e.idByMAC(rbBridge)
	e.tick(time.Minute)
	e.record(rbARP()...)
	if d := e.only(); d.ID != bridge {
		t.Fatalf("kept %s, want %s", d.ID, bridge)
	}
	if got := e.mergedInto(port); got != bridge {
		t.Fatalf("the joined row leads to %q, want %s", got, bridge)
	}
	third := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "192.168.40.99"})
	if err := e.svc.Merge(e.ctx(), "anna", third, bridge); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{port, bridge} {
		if got := e.mergedInto(id); got != third {
			t.Errorf("after the second join %s leads to %q, want %s", id, got, third)
		}
	}
	if got := e.mergedInto("a-never"); got != "" {
		t.Errorf("an id no device had leads to %q", got)
	}
}

// INV-76: the redirect ends when the merged device is a device again (split), when the kept one is deleted, and after its life.
func TestContract_INV76_TheRedirectEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pair := func() (kept, gone string) {
		t.Helper()
		e.tick(time.Minute)
		e.record(dhcp(burnt1, "10.142.0.60", "one")...)
		e.record(dhcp(burnt2, "10.142.0.61", "two")...)
		kept, gone = e.idByMAC(burnt1), e.idByMAC(burnt2)
		if err := e.svc.Merge(e.ctx(), "anna", kept, gone); err != nil {
			t.Fatal(err)
		}
		if got := e.mergedInto(gone); got != kept {
			t.Fatalf("%s leads to %q, want %s", gone, got, kept)
		}
		return kept, gone
	}
	kept, gone := pair()
	if id, err := e.svc.Split(e.ctx(), "anna", kept, "10.142.0.61"); err != nil || id != gone {
		t.Fatalf("split: %s %v, want the id %s back", id, err, gone)
	}
	if n := e.count(`SELECT count(*) FROM inv_moved`); n != 0 {
		t.Errorf("%d redirects after the split", n)
	}
	if err := e.svc.DeleteDevice(e.ctx(), "anna", gone, ""); err != nil {
		t.Fatal(err)
	}
	if got := e.mergedInto(gone); got != "" {
		t.Errorf("a deleted device leads to %q", got)
	}
	kept, gone = pair()
	if err := e.svc.DeleteDevice(e.ctx(), "anna", kept, ""); err != nil {
		t.Fatal(err)
	}
	if got := e.mergedInto(gone); got != "" {
		t.Errorf("after the kept device was deleted %s leads to %q", gone, got)
	}
	_, gone = pair()
	e.tick(401 * 24 * time.Hour)
	if err := e.svc.PruneAgentSoftware(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if got := e.mergedInto(gone); got != "" {
		t.Errorf("after 401 days %s leads to %q", gone, got)
	}
}

// INV-76 as the browser gets it: merged_into sits in the error of the 404.
func TestContract_INV76_TheAnswerNamesTheKeptDevice(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	a.record(dhcp(burnt1, "10.142.0.60", "one")...)
	a.record(dhcp(burnt2, "10.142.0.61", "two")...)
	kept, gone := a.idByMAC(burnt1), a.idByMAC(burnt2)
	if err := a.svc.Merge(a.ctx(), "anna", kept, gone); err != nil {
		t.Fatal(err)
	}
	body := a.want("GET", "/inventory/devices/"+gone, "viewer", "", 404, "not_found")
	if got := body["error"].(map[string]any)["merged_into"]; got != kept {
		t.Errorf("merged_into %v, want %s", got, kept)
	}
	body = a.want("GET", "/inventory/devices/a-never", "viewer", "", 404, "not_found")
	if got, ok := body["error"].(map[string]any)["merged_into"]; ok {
		t.Errorf("an id no device had answers merged_into %v", got)
	}
}

// INV-76: a row left by a build that does not know the table (a rollback, then a split that gave the id back) never stops a later join.
func TestContract_INV76_AStaleRowNeverStopsAJoin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(dhcp(burnt1, "10.142.0.60", "one")...)
	e.record(dhcp(burnt2, "10.142.0.61", "two")...)
	x, y := e.idByMAC(burnt1), e.idByMAC(burnt2)
	e.exec(`INSERT INTO inv_moved (old_id, asset_id, moved_at) VALUES (?, ?, '2026-11-09T10:00:00.000Z')`, x, y)
	if err := e.svc.Merge(e.ctx(), "anna", x, y); err != nil {
		t.Fatal(err)
	}
	if got := e.mergedInto(y); got != x {
		t.Errorf("%s leads to %q, want %s", y, got, x)
	}
	if n := e.count(`SELECT count(*) FROM inv_moved`); n != 1 {
		t.Errorf("%d rows, want one", n)
	}
}

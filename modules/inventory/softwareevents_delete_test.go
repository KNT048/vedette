package inventory_test

import (
	"testing"

	"github.com/knt048/vedette/modules/inventory"
)

// Deleting a device removes everything kept about it, the history of its software included: the products, versions and the people who
// changed them are what a customer asked to forget.
func TestContract_DeleteDeviceRemovesItsSoftwareHistory(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addDevice(inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: "192.168.30.1", Name: "edge-fw"})
	var lineID string
	for _, s := range e.detail(id).Asset.Software {
		if s.Source == "manual" {
			lineID = s.ID
		}
	}
	if lineID == "" {
		t.Fatal("the device has no manual software line")
	}
	if err := e.svc.SetSoftwareVersion(e.ctx(), "it@acme.example", id, lineID, "7.4.8"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_software_event WHERE asset_id = ?`, id); n == 0 {
		t.Fatal("the version change left no software history to delete")
	}
	if err := e.svc.DeleteDevice(e.ctx(), "it@acme.example", id, ""); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_software_event WHERE asset_id = ?`, id); n != 0 {
		t.Errorf("%d software history rows of the deleted device remain", n)
	}
}

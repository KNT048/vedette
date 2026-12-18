package inventory

import (
	"encoding/json"
	"os"
	"testing"
)

// namingCase is one case of testdata/naming.json, which the web's displayName runs too (nameOf.test.ts): one rule, one name.
type namingCase struct {
	Group, Name     string
	User, Host, MAC string
	Vendor, Model   string
	VendorSource    string `json:"vendor_source"`
	AppliedVendor   string `json:"applied_vendor"`
	AppliedModel    string `json:"applied_model"`
	OS, IP, Want    string
}

func namingCases(t *testing.T, group string) []namingCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/naming.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Cases []namingCase }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var out []namingCase
	for _, c := range f.Cases {
		if c.Group == group {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s case", group)
	}
	return out
}

func runNamingCases(t *testing.T, group string) {
	t.Helper()
	for _, c := range namingCases(t, group) {
		got := DisplayName(NameFacts{UserName: c.User, Hostname: c.Host, MAC: c.MAC, Vendor: c.Vendor, Model: c.Model, CardVendor: CardVendor(c.VendorSource),
			AppliedVendor: c.AppliedVendor, AppliedModel: c.AppliedModel, OS: c.OS, IP: c.IP, Origin: "discovered"})
		if got != c.Want {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Want)
		}
	}
}

// A host name that holds the device's own MAC (all 12 hex digits or the last 6: Brother "BRW<mac>", HP "NPI<last 6>", "ESP_<last 6>")
// is a factory name: it gives way to a maker and model the device states, and still beats a card maker's model, the OS product and
// "<maker> device", so findings and audit rows keep it while nothing better is known. Another device's MAC, or 5 of its digits, is a
// real name; a person's name beats all.
func TestDisplayName_FactoryHostNameGivesWay(t *testing.T) {
	t.Parallel()
	runNamingCases(t, "factory")
}

// A model that starts with its maker's first word is shown alone ("Brother DCP-T720DW", never "Brother Brother DCP-T720DW").
func TestDisplayName_ModelStartsWithItsMaker(t *testing.T) { t.Parallel(); runNamingCases(t, "join") }

// The pages' maker and model (INV-67): an applied maker of another company takes the card maker's place, one of the same company
// changes nothing, an applied maker alone ranks below the OS the device states, a stated maker beats it, an applied model only fills
// a missing one. Through the store: a Devices page row is named so, and every other reader (Names: findings, notify, audit) is not.
func TestDisplayName_AppliedMakerOnPagesOnly(t *testing.T) {
	t.Parallel()
	runNamingCases(t, "applied")
	e := newApplierEnv(t)
	const mac = "18:47:3d:a2:c3:d4"
	e.device("a1", fuguiCard, "passive", "Chongqing Fugui Electronics Co.,Ltd.")
	e.observe("a1", "mac", "passive", mac)
	e.observe("a1", "model", "passive", "Brother DCP-T720DW")
	e.observe("a1", "hostname", "passive", "BRW18473DA2C3D4")
	ev := e.reading("a1", "sysdescr", "fp1")
	e.set("a1", SourceRecog, val("vendor", "Brother", ev, e.ts()))
	page, err := e.svc.DevicesPage(t.Context(), DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ShownApplied == nil {
		t.Fatalf("the premise: one row that shows an applied maker, got %+v", page.Items)
	}
	if got := page.Items[0].Name(); got != "Brother DCP-T720DW" {
		t.Errorf("the Devices page names it %q, want the applied maker's model", got)
	}
	names, err := e.svc.Names(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := names["a1"]; got != "BRW18473DA2C3D4" {
		t.Errorf("Names (findings, notify, audit) %q, want the observed facts' name: the factory host name", got)
	}
	d, err := e.svc.Device(t.Context(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Name(); got != "BRW18473DA2C3D4" {
		t.Errorf("a reader other than the pages names it %q", got)
	}
}

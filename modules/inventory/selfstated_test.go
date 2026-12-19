package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

func matchRow(t *testing.T, e *env, id, product string) (inventory.MatchSoftware, bool) {
	t.Helper()
	m, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("match input: %v %v", ok, err)
	}
	for _, s := range m.Software {
		if s.Product == product {
			return s, true
		}
	}
	return inventory.MatchSoftware{}, false
}

// A scan's reading with the stated mark is the device's own word (MatchSoftware.SelfStated), for any maker; a reading without it is not,
// whatever its name reads like; and a guess is never the device's word, even when a writer gives it the mark: it is stored as nmap's
// guess, or left out of a list that covers only the stated readings.
func TestMatchInput_AGuessIsNeverSelfStated(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := observe.AssetHint{IP: netip.MustParseAddr(switchIP), MAC: "aa:bb:cc:00:00:41"}
	e.record(observe.Observation{AssetHint: h, Field: observe.Vendor, Value: "Hewlett Packard Enterprise", Source: observe.Nmap, Confidence: 0.6})
	ilo := observe.Software{Display: "HPE iLO 4 firmware 2.77", Vendor: "hp", Product: "integrated lights-out 4 firmware", Version: "2.77",
		CPE: "cpe:2.3:o:hp:integrated_lights-out_4_firmware:2.77:*:*:*:*:*:*:*", Confidence: 0.95, Instance: observe.StatedInstance}
	guess := observe.Software{Display: "VMware ESXi 8.0.3 (build 99999999)", Vendor: "vmware", Product: "esxi", Version: "8.0.3", Confidence: 0.95,
		Guess: true, Instance: observe.StatedInstance}
	banner := observe.Software{Display: "Acme httpd 2.4", Vendor: "acme", Product: "httpd", Version: "2.4", Confidence: 0.8}
	if err := e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: h.IP}, observe.Nmap, []string{"", observe.StatedInstance, "os_guess"},
		[]observe.Software{ilo, guess, banner}); err != nil {
		t.Fatal(err)
	}
	id := e.idOf(switchIP)
	if s, ok := matchRow(t, e, id, "integrated lights-out 4 firmware"); !ok || !s.SelfStated || s.Guess {
		t.Errorf("the iLO's statement: %+v (found %v), want SelfStated", s, ok)
	}
	if s, ok := matchRow(t, e, id, "httpd"); !ok || s.SelfStated {
		t.Errorf("a banner: %+v (found %v), want not SelfStated", s, ok)
	}
	if s, ok := matchRow(t, e, id, "esxi"); ok && (s.SelfStated || !s.Guess) {
		t.Errorf("a guess with the stated mark: %+v, want a guess and never SelfStated", s)
	}
}

package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// An agent's list may give the same versions with other parts of the product installed (PkgMeta.Parts): a desktop runtime added at
// the runtime's version, or a box that reads them for the first time. The keys and the versions stay, the findings change: the device
// is announced to be matched again, once. The parts of a release are what any agent reading it names.
func TestPackageParts_AChangeIsMatchedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.60")}
	row := func(version, parts string) observe.Software {
		return observe.Software{Display: "Microsoft.NETCore.App " + version + " (x64)", Vendor: "Microsoft", Product: ".NET", Version: version,
			Confidence: 0.95, Meta: observe.PkgMeta{Parts: parts}}
	}
	other := observe.Software{Display: "7-Zip", Vendor: "Igor Pavlov", Product: "7-Zip", Version: "24.09", Confidence: 0.95}
	report := func(src observe.Source, items ...observe.Software) int {
		t.Helper()
		sightedBy(t.Context(), t, e.svc, hint, src)
		e.ev.reset()
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, src, nil, items); err != nil {
			t.Fatal(err)
		}
		return len(e.ev.named(inventory.EventSoftwareChanged))
	}
	report(observe.Osquery, row("8.0.19", ""), other) // the list as stored before the parts were read
	id := e.idOf("192.0.2.60")
	parts := func() map[string]string {
		t.Helper()
		m, ok, err := e.svc.MatchInput(e.ctx(), id)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		out := map[string]string{}
		for _, s := range m.Software {
			if s.Product == ".NET" {
				out[s.Version] = s.Meta.Parts
			} else if s.Meta.Parts != "" {
				t.Errorf("parts on %s: %q", s.Display, s.Meta.Parts)
			}
		}
		return out
	}
	for _, step := range []struct {
		src    observe.Source
		parts  string
		events int
		want   string
	}{
		{observe.Osquery, "runtime", 1, "runtime"},
		{observe.Osquery, "runtime", 0, "runtime"},
		{observe.Osquery, "desktop runtime", 1, "desktop runtime"},
		{observe.Wazuh, "runtime sdk", 1, "desktop runtime sdk"},
		{observe.Wazuh, "runtime sdk", 0, "desktop runtime sdk"},
		{observe.Osquery, "runtime", 1, "runtime sdk"}, // the desktop runtime removed
		{observe.Wazuh, "runtime", 1, "runtime"},
	} {
		if n := report(step.src, row("8.0.19", step.parts), other); n != step.events {
			t.Errorf("%s %q: %d software events, want %d", step.src, step.parts, n, step.events)
		}
		if got := parts()["8.0.19"]; got != step.want {
			t.Errorf("%s %q: parts %q, want %q", step.src, step.parts, got, step.want)
		}
	}
}

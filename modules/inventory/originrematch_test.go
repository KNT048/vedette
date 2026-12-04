package inventory_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// Who built a package (INV-29) decides how findings judges it: a distribution's build by the distribution's data, a third party's
// build by its upstream ranges. The same release read again with another builder is a change of the device's software: findings
// matches the device again, as for a new release.
func TestContract_AnotherBuilderOfTheSameReleaseMatchesTheDeviceAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := e.ctx()
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.74")}
	glibc := func(origin string) observe.Software {
		return observe.Software{Display: "glibc", Vendor: "GNU", Product: "glibc", Version: "2.34", Confidence: 0.95, Packaged: true,
			PkgVersion: "0:2.34-60.el9", PkgSource: "glibc", Meta: observe.PkgMeta{Origin: origin, Vendor: "Rocky Enterprise Software Foundation"}}
	}
	send := func(item observe.Software) int {
		t.Helper()
		e.tick(time.Hour)
		e.ev.reset()
		sightedBy(ctx, t, e.svc, hint, observe.Osquery)
		if err := e.svc.ReplaceSoftware(ctx, hint, observe.Osquery, nil, []observe.Software{item}); err != nil {
			t.Fatal(err)
		}
		return len(e.ev.named(inventory.EventSoftwareChanged))
	}
	send(glibc(observe.OriginVendor))
	if n := send(glibc(observe.OriginVendor)); n != 0 {
		t.Fatalf("the same list again: %d software events, want none", n)
	}
	if n := send(glibc(observe.OriginDistribution)); n != 1 {
		t.Fatalf("the same release now the distribution's build: %d software events, want 1", n)
	}
}

// A list read again as it was is no change, whatever kind its readings are: an agent's package with who built it, a program, a scan's
// service with a CPE, nmap's OS guess (a different score each scan). No software event, no rematch: otherwise every list would match
// every device again.
func TestContract_TheSameListAgainIsNoChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := e.ctx()
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.75")}
	agent := []observe.Software{
		{Display: "glibc", Vendor: "GNU", Product: "glibc", Version: "2.34", Confidence: 0.95, Packaged: true, PkgVersion: "0:2.34-60.el9",
			PkgSource: "glibc", Meta: observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation", Maint: "rockylinux.org"}},
		{Display: "7-Zip 24.08 (x64)", Vendor: "Igor Pavlov", Product: "7-Zip", Version: "24.08", Confidence: 0.9},
	}
	scan := func(score float64) []observe.Software {
		return []observe.Software{
			{Display: "OpenSSH 8.7", Vendor: "OpenBSD", Product: "OpenSSH", Version: "8.7", CPE: "cpe:2.3:a:openbsd:openssh:8.7:*:*:*:*:*:*:*", Confidence: score},
			{Display: "Linux 5.4 - 5.15", Vendor: "Linux", Product: "Kernel", Version: "5.4", Confidence: score, Guess: true},
		}
	}
	send := func(src observe.Source, items []observe.Software) int {
		t.Helper()
		e.tick(time.Hour)
		e.ev.reset()
		sightedBy(ctx, t, e.svc, hint, src)
		if err := e.svc.ReplaceSoftware(ctx, hint, src, nil, items); err != nil {
			t.Fatal(err)
		}
		return len(e.ev.named(inventory.EventSoftwareChanged)) + len(e.ev.named(inventory.EventMatchChanged))
	}
	send(observe.Osquery, agent)
	if n := send(observe.Osquery, agent); n != 0 {
		t.Fatalf("an agent's list read again: %d events, want none", n)
	}
	send(observe.Nmap, scan(0.95))
	if n := send(observe.Nmap, scan(0.98)); n != 0 {
		t.Fatalf("a scan read again with another score: %d events, want none", n)
	}
}

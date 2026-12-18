package inventory

import (
	"database/sql"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

// The three readers of a device's scan facts agree once a person picked regular-scan types: the sweep's protected list
// (ProtectedIPs), the policy (ScanPolicy) and whether the sweep could have seen it (sweptAway). Each reads the type the order by source
// alone picks too: a fragile printer with no scan guess, one whose scan guessed a switch (not fragile) and one whose scan guessed an
// access point (fragile, not picked), all on "follow" with printers picked and their first scan done.
func TestSweepPolicyAndSweptAwayAgreeOnRegularScanTypes(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	ctx := t.Context()
	st, err := e.svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := SettingsInput{Settings: st, ScopeConfirmed: true}
	in.LANRanges = []string{"192.168.10.0/24"}
	in.Active = ActiveWindow{Enabled: true, Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "23:00", To: "05:00", Rate: 50, Exclusions: []string{}}
	in.RegularScanKinds = []string{"printer"}
	if !slices.Contains(in.FragileKinds, "printer") || !slices.Contains(in.FragileKinds, "ap") || slices.Contains(in.FragileKinds, "switch") {
		t.Fatalf("the default fragile types changed: %v", in.FragileKinds)
	}
	if _, err := e.svc.SaveSettings(ctx, "admin@acme.example", in); err != nil {
		t.Fatal(err)
	}
	type dev struct {
		ip, mac, guess string
		scanned        bool // the policy and the sweep may probe it on schedule
	}
	devs := []dev{
		{"192.168.10.60", "02:10:00:00:00:60", "", true},
		{"192.168.10.61", "02:10:00:00:00:61", "switch", true},
		{"192.168.10.62", "02:10:00:00:00:62", "ap", false},
	}
	for _, d := range devs {
		h := observe.AssetHint{IP: netip.MustParseAddr(d.ip), MAC: d.mac}
		obs := []observe.Observation{
			{AssetHint: h, Field: observe.MAC, Value: d.mac, Source: observe.Nmap, Confidence: 0.9}, // the sweep ran and saw it
			{AssetHint: h, Field: observe.Kind, Value: "printer", Source: observe.Passive, Confidence: 0.5},
		}
		if d.guess != "" {
			obs = append(obs, observe.Observation{AssetHint: h, Field: observe.Kind, Value: d.guess, Source: observe.Nmap, Confidence: 0.76})
		}
		if err := e.svc.Record(ctx, obs); err != nil {
			t.Fatal(err)
		}
	}
	addrs, err := e.svc.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if err := e.svc.MarkFirstScan(ctx, addrs[d.ip]); err != nil {
			t.Fatal(err)
		}
	}
	protected, err := e.svc.ProtectedIPs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		id := addrs[d.ip]
		pol, err := e.svc.ScanPolicy(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var swept bool
		if err := e.db.Write(ctx, func(tx *sql.Tx) error {
			var err error
			swept, err = sweptAway(ctx, tx, id, store.FormatTS(e.now.Add(-24*time.Hour)))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		listed := slices.Contains(protected, netip.MustParseAddr(d.ip))
		if pol.Allowed != d.scanned || listed == d.scanned || swept != d.scanned {
			t.Errorf("%s (scan guess %q): policy allows %v, protected %v, swept away %v; want scanned on schedule %v everywhere",
				d.ip, d.guess, pol.Allowed, listed, swept, d.scanned)
		}
	}
}

package inventory_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A device added by hand under a machine's name and the machine found on the network under that name are one machine more often than
// not (the address a person typed was a lease). The name only suggests: nothing here ever joins two devices alone.

// handNamed adds a device by hand under name at ip, with the kind a person gave it.
func handNamed(e *env, name, ip, kind string) string {
	e.t.Helper()
	id := e.addDevice(inventory.AddInput{Vendor: "Synology", Product: "DiskStation Manager", IP: ip, Name: name})
	e.tick(time.Second)
	if err := e.svc.PatchDevice(e.ctx(), "anna", id, inventory.Patch{Kind: &kind}); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// named is a host name read from the card mac at ip by source.
func named(mac, ip, name string, source observe.Source) []observe.Observation {
	h := observe.AssetHint{MAC: mac, IP: netip.MustParseAddr(ip)}
	return []observe.Observation{
		{AssetHint: h, Field: observe.MAC, Value: mac, Source: source, Confidence: 0.9},
		{AssetHint: h, Field: observe.Hostname, Value: name, Source: source, Confidence: 0.9},
	}
}

// agentNamed is what an agent reports: its host name and card.
func agentNamed(node, mac, ip, name string) []observe.Observation {
	h := observe.AssetHint{IP: netip.MustParseAddr(ip), Agent: "osquery:" + node}
	return []observe.Observation{
		{AssetHint: h, Field: observe.Hostname, Value: name, Source: observe.Agent, Confidence: 0.9},
		{AssetHint: h, Field: observe.MAC, Value: mac, Source: observe.Agent, Confidence: 0.9},
	}
}

func reasons(list []inventory.PossibleSame) []string {
	var out []string
	for _, p := range list {
		out = append(out, p.Reason)
	}
	return out
}

func TestSameNameHand_OneFoundDeviceByWhoReadTheName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		obs  []observe.Observation
		why  string
	}{
		{"agent", agentNamed("node-w", burnt1, "10.142.0.117", "DESKTOP-55UKKFV"),
			"Added by hand as DESKTOP-55UKKFV; a device of that name was found at 10.142.0.117 (its agent says so)."},
		{"snmp", named(burnt1, "10.142.0.117", "DESKTOP-55UKKFV", observe.SNMP),
			"Added by hand as DESKTOP-55UKKFV; a device of that name was found at 10.142.0.117 (it says so over SNMP)."},
		{"passive only", named(burnt1, "10.142.0.117", "desktop-55ukkfv", observe.Passive),
			"Added by hand as DESKTOP-55UKKFV; a device of that name was found at 10.142.0.117 (it announced that name on the network)."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			hand := handNamed(e, "DESKTOP-55UKKFV", "10.142.0.134", "pc")
			e.tick(time.Hour)
			e.record(tc.obs...)
			found := e.idByMAC(burnt1)
			got := e.sameAs(hand)
			if len(got) != 1 || got[0].ID != found || got[0].Reason != inventory.ReasonSameNameHand || got[0].Why != tc.why {
				t.Fatalf("offered on the hand-added row: %+v, want %s %q", got, found, tc.why)
			}
			if back := e.sameAs(found); len(back) != 1 || back[0].ID != hand || back[0].Reason != inventory.ReasonSameNameHand {
				t.Errorf("offered on the found device: %+v", back)
			}
			pairs, err := e.svc.PossibleSamePairs(e.ctx())
			if err != nil || len(pairs.Items) != 1 {
				t.Errorf("list: %+v %v", pairs, err)
			}
			if e.devices() != 2 {
				t.Errorf("%d devices: a name never joins", e.devices())
			}
		})
	}
}

func TestSameNameHand_TwoFoundDevicesAreEachOfferedAndMergeInOneStep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hand := handNamed(e, "desktop-5ph79qt", "10.142.0.130", "pc")
	e.tick(time.Hour)
	e.record(named(burnt1, "10.142.0.110", "DESKTOP-5PH79QT", observe.Passive)...) // the cable
	e.record(named(burnt2, "10.142.0.111", "DESKTOP-5PH79QT", observe.Passive)...) // the Wi-Fi card, online with it
	f1, f2 := e.idByMAC(burnt1), e.idByMAC(burnt2)
	got := e.sameAs(hand)
	if len(got) != 2 {
		t.Fatalf("offered: %+v", got)
	}
	for _, p := range got {
		if p.Reason != inventory.ReasonSameNameHand || !strings.Contains(p.Why, "two cards of one machine?") {
			t.Errorf("offer: %+v", p)
		}
	}
	if cards := e.sameAs(f1); !slices_contains(reasons(cards), inventory.ReasonSameNameCards) {
		t.Errorf("the two cards are not offered as one machine: %+v", cards)
	}
	if err := e.svc.MergeMany(e.ctx(), admin, hand, []string{f1, f2}, inventory.MergeChoice{}); err != nil {
		t.Fatal(err)
	}
	if e.devices() != 1 {
		t.Errorf("%d devices after one merge", e.devices())
	}
}

func slices_contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestSameNameHand_NotOffered(t *testing.T) {
	t.Parallel()
	t.Run("a name only a scan read", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		hand := handNamed(e, "DESKTOP-55UKKFV", "10.142.0.134", "pc")
		e.tick(time.Hour)
		e.record(byAddress("10.142.0.117", "DESKTOP-55UKKFV")...)
		if got := e.sameAs(hand); len(got) != 0 {
			t.Errorf("offered: %+v", got)
		}
	})
	t.Run("a generic name", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		hand := handNamed(e, "desktop", "10.142.0.134", "pc")
		e.tick(time.Hour)
		e.record(named(burnt1, "10.142.0.117", "desktop", observe.Passive)...)
		if got := e.sameAs(hand); len(got) != 0 {
			t.Errorf("offered: %+v", got)
		}
	})
	t.Run("a kind both state differently", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		hand := handNamed(e, "annas-thing", "10.142.0.134", "pc")
		e.tick(time.Hour)
		e.record(named(burnt1, "10.142.0.117", "annas-thing", observe.SNMP)...)
		e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: burnt1}, Field: observe.Kind, Value: "printer", Source: observe.SNMP, Confidence: 0.9})
		if got := e.sameAs(hand); len(got) != 0 {
			t.Errorf("offered: %+v", got)
		}
	})
	t.Run("a kind only a scan guessed", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		hand := handNamed(e, "annas-thing", "10.142.0.134", "pc")
		e.tick(time.Hour)
		e.record(named(burnt1, "10.142.0.117", "annas-thing", observe.Passive)...)
		e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: burnt1}, Field: observe.Kind, Value: "printer", Source: observe.Nmap, Confidence: 0.5})
		if got := e.sameAs(hand); len(got) != 1 || got[0].Reason != inventory.ReasonSameNameHand {
			t.Errorf("offered: %+v, want the pair (a guess never blocks)", got)
		}
	})
	t.Run("kept separate", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		hand := handNamed(e, "DESKTOP-55UKKFV", "10.142.0.134", "pc")
		e.tick(time.Hour)
		e.record(named(burnt1, "10.142.0.117", "DESKTOP-55UKKFV", observe.Passive)...)
		if err := e.svc.KeepSeparate(e.ctx(), admin, hand, e.idByMAC(burnt1)); err != nil {
			t.Fatal(err)
		}
		if got := e.sameAs(hand); len(got) != 0 {
			t.Errorf("offered: %+v", got)
		}
	})
	t.Run("an agent on the found device", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		hand := handNamed(e, "DESKTOP-55UKKFV", "10.142.0.134", "pc")
		e.tick(time.Hour)
		e.record(agentNamed("node-a", burnt1, "10.142.0.117", "DESKTOP-55UKKFV")...)
		if got := e.sameAs(hand); len(got) != 1 {
			t.Fatalf("offered: %+v, want the pair (one agent is no conflict with a row without one)", got)
		}
	})
}

// A burned-in row and a private-address row of one machine name that were never online together: a laptop that came back with another
// card keeps its name. Offered, never joined; online together is two machines.
func TestRotatingName_BurnedInAndPrivateApart(t *testing.T) {
	t.Parallel()
	t.Run("apart", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.record(dhcp(burnt1, "10.142.0.120", "truong-luong")...)
		e.tick(time.Hour)
		e.record(dhcp(privMac1, "10.142.0.121", "truong-luong")...)
		got := e.sameAs(e.idByMAC(privMac1))
		if len(got) != 1 || got[0].Reason != inventory.ReasonRotatingName || !strings.Contains(got[0].Why, "one has a hardware MAC address, the other a private Wi-Fi address") {
			t.Errorf("offered: %+v", got)
		}
		if e.devices() != 2 {
			t.Errorf("%d devices: a name never joins a burned-in row", e.devices())
		}
	})
	t.Run("together", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.record(dhcp(burnt1, "10.142.0.120", "truong-luong")...)
		e.record(dhcp(privMac1, "10.142.0.121", "truong-luong")...)
		e.tick(time.Hour)
		e.record(dhcp(burnt1, "10.142.0.120", "truong-luong")...)
		e.record(dhcp(privMac1, "10.142.0.121", "truong-luong")...)
		e.tick(time.Hour)
		if got := e.sameAs(e.idByMAC(privMac1)); len(got) != 0 {
			t.Errorf("offered: %+v", got)
		}
	})
}

// Windows names: offered for two cards of one machine, never joined by the rules (a name anyone can announce); generic names never.
func TestSameNameCards_WindowsMadeName(t *testing.T) {
	t.Parallel()
	t.Run("two cards", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.record(dhcp(burnt1, "10.142.0.10", "DESKTOP-5PH79QT")...)
		e.record(dhcp(burnt2, "10.142.0.11", "DESKTOP-5PH79QT")...)
		got := e.sameAs(e.idByMAC(burnt1))
		if len(got) != 1 || got[0].Reason != inventory.ReasonSameNameCards {
			t.Errorf("offered: %+v", got)
		}
		if e.devices() != 2 {
			t.Errorf("%d devices", e.devices())
		}
	})
	t.Run("a generic name", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.record(dhcp(burnt1, "10.142.0.10", "desktop-pc")...)
		e.record(dhcp(burnt2, "10.142.0.11", "desktop-pc")...)
		if got := e.sameAs(e.idByMAC(burnt1)); len(got) != 0 {
			t.Errorf("offered: %+v", got)
		}
	})
	t.Run("never joined", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.record(dhcp(privMac1, "10.142.0.10", "DESKTOP-5PH79QT")...)
		e.tick(time.Hour)
		e.record(dhcp(privMac2, "10.142.0.11", "DESKTOP-5PH79QT")...)
		if e.devices() != 2 {
			t.Errorf("%d devices: a Windows-made name joins nothing by itself", e.devices())
		}
	})
}

// The kind guard in the join rule: two rows of one name that state another kind are two machines; a scan's guess does not say so.
func TestKindGuard_SameMachineJoin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		source observe.Source
		rows   int
	}{
		{"stated by SNMP", observe.SNMP, 2},
		{"guessed by a scan", observe.Nmap, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.record(dhcp(privMac1, "10.142.0.10", "annas-thing")...)
			if err := e.svc.PatchDevice(e.ctx(), "anna", e.idByMAC(privMac1), inventory.Patch{Kind: ptr("laptop")}); err != nil {
				t.Fatal(err)
			}
			e.tick(time.Hour)
			e.record(append(dhcp(privMac2, "10.142.0.11", "annas-thing"),
				observe.Observation{AssetHint: observe.AssetHint{MAC: privMac2}, Field: observe.Kind, Value: "smartphone", Source: tc.source, Confidence: 0.9})...)
			if e.devices() != tc.rows {
				t.Errorf("%d devices, want %d", e.devices(), tc.rows)
			}
		})
	}
}

// A hand-added laptop and the phone that only took its old address are two machines: the pair #829 offered by the MAC seen there is
// gone when the found row carries a phone's own name and the person typed another kind.
func TestAddressPair_PhoneAtALaptopsOldAddress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind string
		want int
	}{{"laptop", 0}, {"smartphone", 1}} {
		t.Run(tc.kind, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			hand := handNamed(e, "kiens-macbook-air", "10.142.0.101", tc.kind)
			e.tick(time.Hour)
			e.record(dhcp(privMac1, "10.142.0.101", "iPhone")...)
			if got := e.sameAs(hand); len(got) != tc.want {
				t.Errorf("offered %d: %+v", len(got), got)
			}
		})
	}
}

// A person's merge of a hand-added row and its found device: the address a sensor confirmed becomes the main one when no sensor ever
// confirmed the typed one; the typed address stays as another of the device's.
func TestMerge_HandAddedRowTakesTheConfirmedAddress(t *testing.T) {
	t.Parallel()
	for _, confirmed := range []bool{false, true} {
		t.Run(map[bool]string{false: "typed address unconfirmed", true: "typed address confirmed"}[confirmed], func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			hand := handNamed(e, "DESKTOP-55UKKFV", "10.142.0.134", "pc")
			e.tick(time.Hour)
			e.record(agentNamed("node-w", burnt1, "10.142.0.117", "DESKTOP-55UKKFV")...)
			found := e.idByMAC(burnt1)
			if confirmed {
				e.exec(`UPDATE inv_asset SET ip_confirmed_at = ? WHERE id = ?`, e.now.Add(time.Minute).UTC().Format("2006-01-02T15:04:05.000Z"), hand)
			}
			e.tick(time.Hour)
			if err := e.svc.Merge(e.ctx(), admin, hand, found); err != nil {
				t.Fatal(err)
			}
			main, other := "10.142.0.117", "10.142.0.134"
			if confirmed {
				main, other = other, main
			}
			d := e.device(hand)
			var addrs []string
			for _, a := range e.addresses(hand) {
				addrs = append(addrs, a)
			}
			if d.IP != main || !slices_contains(ipsOf(addrs), other) || len(addrs) != 2 {
				t.Errorf("main %s, addresses %v; want main %s and %s kept", d.IP, addrs, main, other)
			}
		})
	}
}

func ipsOf(lines []string) []string {
	var out []string
	for _, l := range lines {
		out = append(out, strings.Fields(l)[0])
	}
	return out
}

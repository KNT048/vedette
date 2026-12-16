package inventory

import "testing"

// The statements come from content/catalog/network-os.json (the rows with card_ouis, read with the card check findings reads too):
// a statement counts on its vendor's card only, and never without a card.
func TestStatedOSReadsTheNetworkOSTable(t *testing.T) {
	for _, c := range []struct {
		os, mac string
		want    bool
	}{
		{"JUNOS 15.1R7.9", "3c:8a:b0:9c:85:ff", true},
		{"JUNOS 15.1R7.9", "00:0c:29:9c:85:ff", false}, // another vendor's card
		{"JUNOS 15.1R7.9", "3e:8a:b0:9c:85:ff", false}, // a private MAC has no vendor
		{"JUNOS 15.1R7.9", "", false},
		{"Juniper EX2200 switch (JUNOS 12)", "3c:8a:b0:9c:85:ff", false}, // a scan's name is no statement
		{"Cisco IOS XE 17.3.1", "3c:8a:b0:9c:85:ff", false},
		{"Cisco IOS XE 17.3.1", "00:00:0c:12:34:56", true},
		{"RouterOS 7.25.2", "48:a9:8a:12:34:56", true}, // Routerboard.com
		{"FortiOS 7.0.1", "00:09:0f:aa:bb:cc", false},  // a row without card_ouis: SNMP only
	} {
		if got := lldpStated(c.os, c.mac); got != c.want {
			t.Errorf("lldpStated(%q, %q) = %v, want %v", c.os, c.mac, got, c.want)
		}
	}
}

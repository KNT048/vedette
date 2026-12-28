package productid

import (
	"testing"
)

// Not parallel while it adds its made-up names to the lists: parallel tests wait for the sequential ones.
func TestReadSystem_ANameAListHoldsForTheMaker(t *testing.T) {
	names.once.Do(loadNames)
	for _, p := range []string{"ridgeos", "linux"} {
		names.dictionary[nameHash("acmeworks", p)] = struct{}{}
	}
	for text, version := range map[string]string{
		"RidgeOS 4.2.1":            "4.2.1",
		"Acmeworks RidgeOS 4.2.1":  "4.2.1", // the maker's own name in front
		"RidgeOS v7.1":             "v7.1",
		"RidgeOS 3.0(2b)":          "3.0(2b)",
		"RidgeOS R81":              "R81",
		"RidgeOS 9.1.1 Update 5":   "9.1.1 Update 5",
		"RidgeOS 20.0.3 MR-3":      "20.0.3 MR-3",
		"RidgeOS 1.2.0 Build 4411": "1.2.0 Build 4411",
	} {
		s, ok := ReadSystem("Acmeworks, Inc.", text)
		if !ok || s.Version != version || s.Product.Vendor != "acmeworks" || s.Product.Product != "RidgeOS" || !s.Derived() || !s.Orderable() {
			t.Errorf("%q: %v %+v", text, ok, s)
		}
	}
	for _, text := range []string{
		"RidgeOS",               // no version
		"RidgeOS 6605",          // a number alone is a model's
		"RidgeOS 6605DN",        // likewise
		"OtherOS 4.2.1",         // no list holds it
		"RidgeOS firmware 1.0",  // a model's firmware, ReadOwnFirmware's
		"Linux 5.15.0",          // a general-purpose system, though a list holds it for the maker
		"Ubuntu 24.04",          //
		"Windows Server 10.0",   //
		"FreeBSD 13.2",          //
		"RidgeOS 4.2.1 and on",  //
		"RidgeOS 2 Extra 4.2.1", // a name with a number is a model's
	} {
		if s, ok := ReadSystem("Acmeworks", text); ok {
			t.Errorf("%q read as %q %q", text, s.Product.Key, s.Version)
		}
	}
	if _, ok := ReadSystem("Otherworks", "RidgeOS 4.2.1"); ok {
		t.Error("another maker's system")
	}
}

// Every system the catalogue lists for device makers reads from "<name> <version>", with the maker's record or with the maker in the
// text; the lists hold no general-purpose system under a device maker.
func TestReadSystem_TheCatalogue(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ maker, text, key string }{
		{"PALO ALTO NETWORKS", "PAN-OS 11.1.4-h1", "palo alto networks|pan-os"},
		{"", "Palo Alto Networks PAN-OS 11.1.4", "palo alto networks|pan-os"},
		{"Fortinet", "FortiSwitchOS 7.4.3", "fortinet|fortiswitch"},
		{"", "VMware ESXi 8.0.2-22380479", "vmware|esxi"},
		{"Dell", "VMware ESXi 8.0.2-22380479", "vmware|esxi"}, // whoever built the server
		{"HPE", "Integrated Lights-Out 6 1.55", ""},           // no list entry of ours
		{"Compaq", "HPE Integrated Lights-Out 5 3.05", "hpe|integrated lights-out 5"},
		{"Citrix", "NetScaler 13.1-49.15", "citrix|netscaler"},
		{"Synology Inc.", "DSM 7.2.1-69057 Update 5", "synology|diskstation manager"},
		{"Check Point", "Gaia R81.20", "check point|gaia"},
		{"Cisco", "Cisco IOS-XE 17.9.4", "cisco|ios xe"},
		{"Juniper Networks", "Junos OS Evolved 23.2R2-S1.3-EVO", "juniper|junos os evolved"},
		{"Juniper Networks", "Juniper Junos OS 23.4R2", "juniper|junos os"},
		{"Juniper Networks", "JUNOS 23.4R2-S1.3-EVO", ""}, // Evolved under Junos OS's word: the row rejects it
	} {
		s, ok := ReadSystem(c.maker, c.text)
		if ok != (c.key != "") || s.Product.Key != c.key {
			t.Errorf("%q %q: %v %q, want %q", c.maker, c.text, ok, s.Product.Key, c.key)
		}
	}
	for _, maker := range []string{"Cisco", "Fortinet", "Juniper", "HPE", "Dell", "Netgate", "Synology", "QNAP", "Ubiquiti", "MikroTik", "F5", "NetApp"} {
		for _, text := range []string{"Linux 5.15.0", "Debian 12.4", "Windows 10.0", "FreeBSD 13.2"} {
			if s, ok := ReadStatementFor(maker, "", text); ok {
				t.Errorf("%s %q read as %q", maker, text, s.Product.Key)
			}
		}
	}
}

// An announcement of a system counts on its maker's card only, and orders against another of the same system only.
func TestReadSystem_CardAndOrder(t *testing.T) {
	t.Parallel()
	a, ok := ReadSystem("Aruba", "ArubaOS 8.6.0.4")
	b, ok2 := ReadSystem("Aruba", "ArubaOS 8.10.0.1")
	if !ok || !ok2 {
		t.Fatal("not read")
	}
	if c, ok := a.Compare(b); !ok || c != -1 {
		t.Errorf("order %d %v", c, ok)
	}
	if a.OnCard("") || a.OnCard("00:00:0c:00:00:01") { // no card, another maker's card
		t.Error("counts on a card that is not the maker's")
	}
}

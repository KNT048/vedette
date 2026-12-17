package recog

import (
	"strings"
	"testing"
	"testing/fstest"
)

// A number whose registrant was bought, or that names no maker, gives today's maker or none: the registry alone would name NetScreen on
// a Juniper firewall and Merlin Gerin on an Eaton or APC UPS.
func TestMakerOfOIDReadsTheSuccessorTable(t *testing.T) {
	s := loaded(t)
	for oid, want := range map[string]string{
		"1.3.6.1.4.1.3224.1.51":            "Juniper Networks", // NetScreen
		"1.3.6.1.4.1.12532.256.2.1":        "Ivanti",           // Neoteris: the Connect Secure gateways
		"1.3.6.1.4.1.2272.204":             "Extreme Networks", // Rapid City: VSP switches
		".1.3.6.1.4.1.6027.1.3.24":         "Dell",             // Force10
		"1.3.6.1.4.1.232.9.4.11":           "HPE",              // Compaq: an iLO
		"1.3.6.1.4.1.3955.6.1.2024.1":      "Cisco",            // Linksys business switch, sold as Cisco Small Business
		"1.3.6.1.4.1.161.19.250.256":       "Cambium Networks", // the Canopy/PMP sub-tree
		"1.3.6.1.4.1.3955.1000.3.24.1":     "Linksys",          // Linksys's own smart switches: the registry's name
		"1.3.6.1.4.1.161.3.1":              "Motorola",         // Motorola outside the PMP sub-tree
		"1.3.6.1.4.1.12356.101.1.10":       "Fortinet, Inc.",   // a number not in the table: the registry
		"1.3.6.1.4.1.15983.1.1.4.1.1.27.1": "Fortinet",         // Meru
	} {
		r, ok := s.MakerOfOID(oid)
		if !ok || r.Vendor != want || r.Certainty != penCertainty {
			t.Errorf("%s: %+v %v, want %s", oid, r, ok, want)
		}
	}
	if r, _ := s.MakerOfOID("1.3.6.1.4.1.161.19.3.1"); r.ID != "pen:161.19" {
		t.Errorf("a sub-tree row's id is %q, want pen:161.19 (the deny list names it so)", r.ID)
	}
	// no maker: a consortium's number, a licensed stack, a split line, an operating system that runs on other makers' machines
	for _, oid := range []string{"1.3.6.1.4.1.16972.1", "1.3.6.1.4.1.89.1.1.62.2", "1.3.6.1.4.1.27282.1.1", "1.3.6.1.4.1.705.1", "1.3.6.1.4.1.935.10.1",
		"1.3.6.1.4.1.2238.4.1.1", "1.3.6.1.4.1.30155.23.1", "1.3.6.1.4.1.40310"} {
		if r, ok := s.MakerOfOID(oid); ok {
			t.Errorf("%s names no maker, gave %+v", oid, r)
		}
	}
}

// Denying a number also denies the table's rows under it; denying a sub-tree leaves the rest of the number to the registry.
func TestSuccessorDeny(t *testing.T) {
	m := miniFS(t, upstreamOne, "<overlay></overlay>", "pen:3955\n")
	m["pen.tsv.gz"] = &fstest.MapFile{Data: gz(t, "3955\tLinksys\n161\tMotorola\n")}
	m["pen-successor.tsv"] = &fstest.MapFile{Data: []byte("# c\n3955.6\tCisco\tbusiness line\n161.19\tCambium Networks\tPMP\n")}
	s, err := LoadFS(m)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := s.MakerOfOID("1.3.6.1.4.1.3955.6.1"); ok {
		t.Errorf("a denied number's sub-tree gave %+v", r)
	}
	m["deny.txt"] = &fstest.MapFile{Data: []byte("pen:161.19\n")}
	d, err := LoadFS(m)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := d.MakerOfOID("1.3.6.1.4.1.161.19.1"); ok {
		t.Errorf("a denied sub-tree gave %+v", r)
	}
	if r, ok := d.MakerOfOID("1.3.6.1.4.1.161.1"); !ok || r.Vendor != "Motorola" {
		t.Errorf("the rest of the number: %+v %v", r, ok)
	}
	if r, ok := d.MakerOfOID("1.3.6.1.4.1.3955.6.1"); !ok || r.Vendor != "Cisco" || r.ID != "pen:3955.6" {
		t.Errorf("%+v %v", r, ok)
	}
	m["pen-successor.tsv"] = &fstest.MapFile{Data: []byte("3955.6\tCisco\tbusiness line\n")}
	e, err := LoadFS(m)
	if err != nil {
		t.Fatal(err)
	}
	if e.Revision() == d.Revision() {
		t.Error("the successor table does not move the revision")
	}
}

// The table is our own data: a row that does not parse stops the load instead of being skipped.
func TestSuccessorTableRefusesBadRows(t *testing.T) {
	for name, row := range map[string]string{
		"two fields":        "3224\tJuniper Networks\n",
		"no reason":         "3224\tJuniper Networks\t \n",
		"not a number":      "x3224\tJuniper Networks\twhy\n",
		"leading zero":      "03224\tJuniper Networks\twhy\n",
		"maker shape":       "3224\t<b>Juniper</b>\twhy\n",
		"twice":             "3224\tJuniper Networks\twhy\n3224\t-\twhy\n",
		"an agent's number": "8072\tNet-SNMP\twhy\n",
	} {
		m := miniFS(t, upstreamOne, "<overlay></overlay>", "")
		m["pen-successor.tsv"] = &fstest.MapFile{Data: []byte(row)}
		if _, err := LoadFS(m); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	none := 0
	for _, r := range loaded(t).successors {
		if r.maker == "" {
			none++
		}
	}
	if n := len(loaded(t).successors); n < 16 || none == 0 {
		t.Errorf("the embedded table has %d rows, %d without a maker", n, none)
	}
}

// A system that runs on other makers' machines names who wrote it, not who built the device; a service's vendor (an SNMP agent, a DHCP
// client) never names the device's maker.
func TestOSOnlyVendorIsNeverTheMaker(t *testing.T) {
	for _, c := range []struct {
		values     map[string]string
		vendor, os string
	}{
		{map[string]string{"os.vendor": "Microsoft", "os.product": "Windows Server 2019", "os.version": "1809"}, "", "Microsoft Windows Server 2019 1809"},
		{map[string]string{"os.vendor": "FreeBSD", "os.product": "FreeBSD", "os.version": "13.2"}, "", "FreeBSD 13.2"},
		{map[string]string{"os.vendor": "Red Hat", "os.family": "Linux", "os.product": "Enterprise Linux", "os.version": "9.3"}, "", "Red Hat Enterprise Linux 9.3"},
		{map[string]string{"os.vendor": "VMware", "os.product": "VMware ESXi Server", "os.version": "8.0.2"}, "", "VMware ESXi Server 8.0.2"},
		{map[string]string{"os.vendor": "Google", "os.product": "Android", "os.version": "14"}, "", "Google Android 14"},
		{map[string]string{"os.vendor": "Microsoft", "os.family": "Windows", "os.product": "Windows", "hw.vendor": "Dell", "hw.model": "R750"}, "Dell", "Microsoft Windows"},
		{map[string]string{"service.vendor": "Net-SNMP", "service.product": "SNMP Agent"}, "", ""},
		{map[string]string{"service.vendor": "OpenBSD", "service.product": "OpenSSH", "service.version": "9.6"}, "", ""},
		// a maker that also builds the machines its system runs on stays the maker
		{map[string]string{"os.vendor": "Fortinet", "os.product": "FortiOS", "os.version": "7.4.3"}, "Fortinet", "Fortinet FortiOS 7.4.3"},
		{map[string]string{"os.vendor": "MikroTik", "os.product": "RouterOS", "os.version": "7.16.2"}, "MikroTik", "MikroTik RouterOS 7.16.2"},
	} {
		r := Render(Match{ID: "t", Certainty: 1, Values: c.values})
		if r.Vendor != c.vendor || r.OS != c.os {
			t.Errorf("%v: vendor %q os %q, want %q %q", c.values, r.Vendor, r.OS, c.vendor, c.os)
		}
	}
	for v := range osOnlyVendors {
		if v != strings.ToLower(v) {
			t.Errorf("%q: the list is matched in lower case", v)
		}
	}
}

package inventory

import "testing"

func TestMachineNameLoose(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ host, strict, loose string }{
		{"DESKTOP-5PH79QT", "", "desktop-5ph79qt"},
		{"LAPTOP-ABCDEFGHIJK.home.arpa", "", "laptop-abcdefghijk"},
		{"WIN-ABCDEFG", "", "win-abcdefg"},
		{"WIN-ABC", "", ""},              // too short a suffix
		{"DESKTOP-ABCDEFGHIJKL", "", ""}, // too long
		{"desktop-pc", "", ""},           // a name a person chose, still system-made
		{"desktop", "", ""},              // generic
		{"iPhone", "", ""},               // generic
		{"Galaxy-S22-Ultra", "", ""},     // a model
		{"annas-macbook", "annas-macbook", "annas-macbook"},
		{"Truong-Luong.local", "truong-luong", "truong-luong"},
		{"dhcp-192-168-1-20", "", ""},
	} {
		if got := machineName(tc.host); got != tc.strict {
			t.Errorf("machineName(%q) = %q, want %q", tc.host, got, tc.strict)
		}
		if got := machineNameLoose(tc.host); got != tc.loose {
			t.Errorf("machineNameLoose(%q) = %q, want %q", tc.host, got, tc.loose)
		}
	}
}

func TestKindGroupOf(t *testing.T) {
	t.Parallel()
	same := [][2]string{{"nas", "server"}, {"server", "pc"}, {"firewall", "router"}, {"ap", "switch"}, {"laptop", "workstation"}}
	for _, p := range same {
		if kindsClash(kindGroupOf(p[0]), kindGroupOf(p[1])) {
			t.Errorf("%s and %s are one group", p[0], p[1])
		}
	}
	differs := [][2]string{{"pc", "smartphone"}, {"printer", "pc"}, {"firewall", "pc"}, {"camera", "nas"}}
	for _, p := range differs {
		if !kindsClash(kindGroupOf(p[0]), kindGroupOf(p[1])) {
			t.Errorf("%s and %s are two groups", p[0], p[1])
		}
	}
	for _, none := range []string{"", "unknown", "nonsense"} {
		if kindGroupOf(none) != "" || kindsClash(kindGroupOf(none), "computer") {
			t.Errorf("%q states no kind", none)
		}
	}
}

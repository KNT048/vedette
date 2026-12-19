package findings

import "testing"

// The basis of a detection says where the version came from, by one rule: a version the device states itself (agent, SNMP, its answer
// to the box's question, its own announcement, a stated release or firmware) is device_version; only a scan or nmap reading is a banner.
func TestDetectionBasis_OwnWordIsDeviceVersion(t *testing.T) {
	cases := []struct {
		name string
		sw   Software
		want DetectionBasis
	}{
		{"agent", Software{ID: "s1", Source: "agent"}, DetectDeviceVersion},
		{"osquery", Software{ID: "s1", Source: "osquery"}, DetectDeviceVersion},
		{"wazuh", Software{ID: "s1", Source: "wazuh"}, DetectDeviceVersion},
		{"snmp", Software{ID: "s1", Source: "snmp"}, DetectDeviceVersion},
		{"ask answer", Software{ID: "s1", Source: "ask"}, DetectDeviceVersion},
		{"passive announcement", Software{ID: "s1", Source: "passive"}, DetectDeviceVersion},
		{"self-stated firmware", Software{ID: "s1", Source: "nmap", SelfStated: true}, DetectDeviceVersion},
		{"stated release", Software{ID: "s1", Source: "nmap", stated: true}, DetectDeviceVersion},
		{"guessed self-stated row", Software{ID: "s1", Source: "nmap", SelfStated: true, Guess: true}, DetectBannerVersion},
		{"nmap banner", Software{ID: "s1", Source: "nmap"}, DetectBannerVersion},
		{"scan banner", Software{ID: "s1", Source: "scan"}, DetectBannerVersion},
	}
	for _, c := range cases {
		a := Asset{ID: "a-1", Software: []Software{c.sw}}
		lines := map[string]line{"s1": {sw: c.sw, reading: &Reading{Version: "1.0", Source: c.sw.Source}}}
		_ = a
		m := Match{SoftwareID: "s1", Basis: BasisVersion, Evidence: Evidence{}}
		if got := detectionOf(m, lines).Basis; got != c.want {
			t.Errorf("%s: match basis %q, want %q", c.name, got, c.want)
		}
		v := Vuln{CVE: "CVE-2024-0001"}
		if d, ok := lineDetection(a, lines, "s1", v, "x", Evidence{}); !ok || d.Basis != c.want {
			t.Errorf("%s: check basis %q (%v), want %q", c.name, d.Basis, ok, c.want)
		}
	}
}

package versionscheme

import "testing"

func TestCompareOSLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		// PAN-OS: release x.y.z then the hotfix, the maker's own and NVD's CPE form
		{"PAN-OS 10.1.14-h6", "PAN-OS 10.1.14-h2", 1, true},
		{"PAN-OS 10.1.14-h2", "PAN-OS 10.1.14-h6", -1, true},
		{"PAN-OS 10.1.14", "PAN-OS 10.1.14-h1", -1, true},
		{"PAN-OS 10.1.15", "PAN-OS 10.1.14-h9", 1, true},
		{"PAN-OS 10.2.3", "PAN-OS 10.1.14-h6", 1, true},
		{"PAN-OS 10.1.14-h6", "pan-os 10.1.14-h6", 0, true},
		{"Palo Alto Networks PAN-OS 10.2.3-h11", "PAN-OS 10.2.3-h2", 1, true}, // one product name per line
		{"PAN-OS 10.1", "PAN-OS 10.1.14", 0, false},                           // no release
		{"PAN-OS 10.1.14-hotfix", "PAN-OS 10.1.14", 0, false},
		// DSM: line, build, update
		{"DSM 7.2.1-69057 Update 5", "DSM 7.2.1-69057 Update 4", 1, true},
		{"DSM 7.2.1-69057 Update 5", "DSM 7.2.1-69057-5", 0, true},
		{"DSM 7.2.1-69057", "DSM 7.2.1-69057 Update 1", -1, true},
		{"DSM 7.2.2-72806", "DSM 7.2.1-69057 Update 9", 1, true},
		{"Synology DSM 7.1-42962", "DSM 6.2-25426", 1, true},
		{"DSM 7.2", "DSM 7.2.1-69057", 0, false}, // the start of a line is no release
		// NetScaler: line, then build
		{"NetScaler 13.1-49.15", "NetScaler 13.1-49.13", 1, true},
		{"NetScaler 13.1-49.15", "NetScaler 13.0-91.13", 1, true},
		{"Citrix NetScaler 14.1-8.50", "NetScaler 13.1-49.15", 1, true},
		// TP-Link switch firmware: release, build date, build number
		{"TP-Link firmware 3.0.6 Build 20210105 Rel.55968", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968", 1, true},
		{"TP-Link firmware 3.0.7 Build 20190101 Rel.10000", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968", 1, true},
		{"TP-Link firmware 3.0.6 Build 20200805 Rel.56000", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968", 1, true},
		{"TP-Link firmware 3.0.6 Build 20200805 Rel.55968", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968", 0, true},
		// not orderable here
		{"PAN-OS 10.1.14", "DSM 7.2.1-69057", 0, false}, // two lines
		{"FortiOS 7.4.13", "FortiOS 7.0.1", 0, false},   // a row of network-os.json reads it, not this package
		{"Alpine Linux 3.23", "Alpine Linux 3.20", 0, false},
		{"", "PAN-OS 10.1.14", 0, false},
	} {
		got, ok := CompareOSLine(c.a, c.b)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%q vs %q: %d %v, want %d %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

// Every name of a line reads into that line, and no name is another line's.
func TestOSLineNamesAreOneProductPerLine(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	for key, names := range OSLineNames() {
		if len(names) == 0 {
			t.Errorf("%s has no name", key)
		}
		for _, n := range names {
			if other, dup := seen[n]; dup {
				t.Errorf("%q names both %s and %s", n, other, key)
			}
			seen[n] = key
		}
	}
	for _, c := range []struct{ text, line string }{
		{"PAN-OS 10.1.14-h6", "pan-os"}, {"Palo Alto Networks PAN-OS 10.1.14", "pan-os"}, {"DSM 7.2.1-69057 Update 5", "dsm"},
		{"NetScaler 13.1-49.15", "netscaler"}, {"TP-Link firmware 3.0.6 Build 20200805 Rel.55968", "tp-link firmware"},
	} {
		if line, _, ok := OSLine(c.text); !ok || line != c.line {
			t.Errorf("%q: %q %v, want %q", c.text, line, ok, c.line)
		}
	}
}

package capture

import "testing"

// RouterOS over SNMP states its version with or without the release channel, and Arista EOS may add its build after the release. Each
// string is written for this test in the layout the vendor uses (models and versions chosen here).
func TestParseSysDescVersionForms(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ desc, model, os string }{
		{"RouterOS hEX-S 7.16.2", "hEX-S", "RouterOS 7.16.2"},
		{"RouterOS hEX-S 7.16.2 (stable)", "hEX-S", "RouterOS 7.16.2"},
		{"RouterOS CRS310-8G+2S+ 7.18beta4", "CRS310-8G+2S+", "RouterOS 7.18beta4"},
		{"RouterOS RB4011iGS+ 7.17rc2 (testing)", "RB4011iGS+", "RouterOS 7.17rc2"},
		{"RouterOS RB4011iGS+", "RB4011iGS+", ""},
		{"Arista Networks EOS version 4.31.2F-35442176.4312F running on an Arista Networks DCS-7280CR3-32P4", "DCS-7280CR3-32P4", "Arista EOS 4.31.2F"},
		{"Arista Networks EOS version 4.29.5M running on an Arista Networks DCS-7020TR-48", "DCS-7020TR-48", "Arista EOS 4.29.5M"},
		// near misses: nothing, never a model with the version glued to it
		{"RouterOS hEX-S 7.16.2 stable", "", ""},
		{"RouterOS hEX-S 7.16.2 (stable) extra", "", ""},
		{"Arista Networks EOS version 4.31.2F-35442176 4312F running on an Arista Networks DCS-7280CR3-32P4", "", ""},
	} {
		if m, o := parseSysDesc(c.desc); m != c.model || o != c.os {
			t.Errorf("%q: got %q, %q; want %q, %q", c.desc, m, o, c.model, c.os)
		}
	}
}

// A description that is one token with a digit is the model, unless its shape says it is something a person or a build wrote there:
// a version, a git describe, a host or chip name in lower case, a numbered label, a chip's part number. Each refused shape has a model
// of the same length beside it that is kept. The strings are written for this test.
func TestBareDescriptionIsAModelOnlyInAModelsShape(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		desc  string
		model bool
	}{
		{"GS308T", true},
		{"TL-SG3428", true},
		{"TL-SG2210P", true},
		{"USG40W", true},
		{"T40-ADV", true},
		{"EDS-408A", true},
		{"FortiGate-80F", true},
		{"FGT_80F_POE", true},
		{"AnyBox/16", true},
		{"P-870HN-51B", true},
		{"NetBox-4.2.1", false},   // model and version
		{"Router_V3.10.2", false}, // name and version
		{"BOX-2.11.4b7", false},   // image name
		{"7-12-g4be19c0", false},  // git describe
		{"4-2-G4BE19C0a", true},   // not a describe: capitals and a different tail
		{"edge-rtr2", false},      // a host name
		{"soc6850", false},        // a chip in lower case
		{"20231104", false},       // a number alone: a date or a serial
		{"OFFICE-RACK02", false},  // a numbered label
		{"BRANCH-SWITCH07", false},
		{"XS728T", true},    // a model that ends in a number not led by a zero
		{"MS510TXUP", true}, // a model with letters after its number
		{"RTL9301-24G", false},
		{"BCM6858-REF", false},
		{"QCA9563", false},
		{"MT7621A", false},
	} {
		m, o := parseSysDesc(c.desc)
		if o != "" || (m == c.desc) != c.model || (m != "" && m != c.desc) {
			t.Errorf("%q: model %q os %q; want a model: %v", c.desc, m, o, c.model)
		}
	}
}

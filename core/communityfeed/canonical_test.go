package communityfeed

import (
	"slices"
	"testing"
)

func TestSchemes_DottedAndEveryVersionScheme(t *testing.T) {
	t.Parallel()
	got := Schemes()
	for _, want := range []string{"dotted/1", "vmware-esxi/1", "synology-dsm/1", "citrix-netscaler/1", "juniper-junos/1", "java/1", "linux-kernel/1"} {
		if !slices.Contains(got, want) || !KnownScheme(want) {
			t.Errorf("%s missing from %v", want, got)
		}
	}
	for _, s := range got {
		if !schemeRE.MatchString(s) {
			t.Errorf("%s does not have the wire's shape", s)
		}
	}
	for _, s := range []string{"", "dotted", "dotted/2", "vmware-esxi", "esxi/1", "tomcat/1"} {
		if KnownScheme(s) {
			t.Errorf("%q is known", s)
		}
	}
}

// A line start and a per-line fix in a named scheme validate; the box's line start of a product with no scheme ("102") too.
func TestValidate_CanonicalBoundsOfEachScheme(t *testing.T) {
	t.Parallel()
	cases := []struct {
		scheme string
		ranges []Range
	}{
		{"dotted/1", []Range{{Introduced: "102", Fixed: "102.0.5"}, {Introduced: "0", Fixed: "4.3p30"}}},
		{"dotted/1", []Range{{Introduced: "1.1.1", Fixed: "1.1.1n"}, {Introduced: "2.4.0-rc1", LastAffected: "2.4.0"}}},
		{"vmware-esxi/1", []Range{{Introduced: "8.0", Fixed: "ESXi80U3d-24585383"}, {Introduced: "0", Fixed: "ESXi-9.0.2.0100-25595025"}}},
		{"synology-dsm/1", []Range{{Introduced: "7.2.1", Fixed: "7.2.1-69057-5"}}},
		{"citrix-netscaler/1", []Range{{Introduced: "14.1", Fixed: "14.1-73.37"}}},
		{"juniper-junos/1", []Range{{Introduced: "21.4", Fixed: "21.4R3-S5.4"}, {Introduced: "15.1X49", Fixed: "15.1X49-D200"}}},
		{"java/1", []Range{{Introduced: "8", Fixed: "1.8.0_491"}, {Introduced: "0", Fixed: "17.0.10"}}},
		{"linux-kernel/1", []Range{{Introduced: "6.1", Fixed: "6.1.149"}, {Introduced: "0", Fixed: "6.17"}}},
	}
	for _, c := range cases {
		it := validItem()
		it.Scheme, it.Ranges, it.Scope.FixedIn = c.scheme, c.ranges, c.ranges[0].Fixed
		if err := it.Validate(); err != nil {
			t.Errorf("%s %+v: %v", c.scheme, c.ranges, err)
		}
	}
}

// Every canonical form is its own, and two spellings of one release in a named scheme give one form.
func TestCanonicalVersion_OneSpellingPerRelease(t *testing.T) {
	t.Parallel()
	same := map[string][]string{
		"dotted/1":           {"4.3p30", "4.3-p30", "4.3 patch 30", "4.3pl30", "v4.3p30", "4.03P30"},
		"juniper-junos/1":    {"21.4R3-S5.4", "21.4r3-s5.4", "21.4R3.2-S5.4"},
		"java/1":             {"1.8.0_491", "8u491"},
		"synology-dsm/1":     {"7.2.1-69057-5", "DSM 7.2.1-69057 Update 5", "7.2.1-69057update5"},
		"citrix-netscaler/1": {"14.1-73.37", "14.1.73.37", "NS14.1: Build 73.37.nc"},
	}
	for scheme, spellings := range same {
		want, ok := CanonicalVersion(scheme, spellings[0])
		if !ok {
			t.Fatalf("%s %q not canonical", scheme, spellings[0])
		}
		for _, s := range spellings {
			if got, ok := CanonicalVersion(scheme, s); !ok || got != want {
				t.Errorf("%s %q = %q, %v; want %q", scheme, s, got, ok, want)
			}
		}
	}
}
